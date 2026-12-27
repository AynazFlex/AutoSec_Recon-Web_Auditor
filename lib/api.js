/**
 * API discovery D1.3: OpenAPI/Swagger, GraphQL introspection и типовые
 * API-пути.
 *
 * Модуль пассивный: ходит только GET/HEAD/OPTIONS через safe mode клиента,
 * не отправляет формы и не подставляет значения параметров. GraphQL
 * introspection выполняется read-only GET-запросом; endpoint'ы из JS
 * только проверяются на доступность, без активных атак.
 */

import { isAllowedByRobots } from "./crawl.js";

export const DEFAULT_API = {
    enabled: true,
    maxCandidates: 40,
    maxSpecBytes: 2 * 1024 * 1024,
    maxSpecPaths: 300,
    introspectGraphql: true,
    respectRobots: true,
    specPaths: [
        "/openapi.json",
        "/swagger.json",
        "/api/openapi.json",
        "/api/swagger.json",
        "/api-docs",
        "/v2/api-docs",
        "/v3/api-docs",
        "/swagger/v1/swagger.json",
        "/docs/openapi.json",
        "/.well-known/openapi.json",
    ],
    graphqlPaths: [
        "/graphql",
        "/api/graphql",
        "/v1/graphql",
        "/gql",
        "/query",
    ],
    commonPaths: [
        "/api",
        "/api/v1",
        "/api/v2",
        "/api/health",
        "/api/status",
        "/api/version",
        "/api/docs",
        "/api/users",
        "/api/v1/users",
        "/api/login",
        "/api/auth",
        "/api/config",
    ],
};

const HTTP_METHODS = [
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
];

const API_PATH = /\/(?:api|v\d+|graphql|gql|rest|internal)(?:\/|$)/i;
const SPEC_HINT = /openapi|swagger|api-docs/i;
const MAX_SCHEMA_DEPTH = 2;
const MAX_SCHEMA_FIELDS = 100;
const DEFAULT_MAX_EXTRA_SPECS = 10;
const DEFAULT_MAX_EXTRA_GRAPHQL = 10;
const GRAPHQL_SEGMENT = /^(?:graphql|gql)$/i;
const STATIC_ASSET_EXT =
    /\.(?:m?js|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|map|mp4|webm|mp3|pdf|zip|gz)$/i;
const INTROSPECTION_QUERY =
    "query IntrospectionQuery { __schema { queryType { name fields { name args { name } } } " +
    "mutationType { name fields { name args { name } } } subscriptionType { name } " +
    "types { name kind } } }";

function stableHash(value) {
    let hash = 5381;
    for (const char of String(value)) {
        hash = ((hash << 5) + hash + char.codePointAt(0)) >>> 0;
    }
    return hash.toString(36);
}

function tryParseJson(text) {
    try {
        return JSON.parse(String(text));
    } catch {
        return null;
    }
}

/** Разыменовывает локальный `$ref` вида `#/components/parameters/X`. */
function resolveLocalRef(root, node) {
    let current = node;
    const seen = new Set();

    while (
        current &&
        typeof current === "object" &&
        typeof current.$ref === "string"
    ) {
        const ref = current.$ref;
        if (!ref.startsWith("#/") || seen.has(ref)) return null;
        seen.add(ref);
        current = ref
            .slice(2)
            .split("/")
            .map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))
            .reduce(
                (value, key) =>
                    value && typeof value === "object" ? value[key] : undefined,
                root
            );
    }

    return current;
}

function normalizeApiUrl(value, baseUrl, origin) {
    try {
        const parsed = new URL(String(value), baseUrl);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return null;
        }
        if (origin && parsed.origin !== origin) return null;
        parsed.hash = "";
        return parsed.toString();
    } catch {
        return null;
    }
}

function collectParameters(root, pathItem, operation) {
    const names = [];
    const seen = new Set();
    let schemaFields = 0;

    const add = (value) => {
        if (typeof value !== "string") return false;
        const name = value.trim();
        if (!name || seen.has(name)) return false;
        seen.add(name);
        names.push(name);
        return true;
    };
    const addSchemaField = (value) => {
        if (schemaFields >= MAX_SCHEMA_FIELDS) return;
        if (add(value)) schemaFields += 1;
    };

    const walkExampleKeys = (value, depth) => {
        if (!value || typeof value !== "object" || Array.isArray(value)) {
            return;
        }
        if (depth > MAX_SCHEMA_DEPTH) return;
        for (const [key, child] of Object.entries(value)) {
            addSchemaField(key);
            if (child && typeof child === "object" && !Array.isArray(child)) {
                walkExampleKeys(child, depth + 1);
            }
        }
    };

    const walkSchema = (rawSchema, depth, ancestors) => {
        if (
            !rawSchema ||
            typeof rawSchema !== "object" ||
            depth > MAX_SCHEMA_DEPTH
        ) {
            return;
        }
        if (ancestors.has(rawSchema)) return;
        const schema = resolveLocalRef(root, rawSchema);
        if (
            !schema ||
            typeof schema !== "object" ||
            ancestors.has(schema)
        ) {
            return;
        }
        const nextAncestors = new Set(ancestors);
        nextAncestors.add(rawSchema);
        nextAncestors.add(schema);

        if (schema.properties && typeof schema.properties === "object") {
            for (const [propertyName, propertySchema] of Object.entries(
                schema.properties
            )) {
                addSchemaField(propertyName);
                if (depth < MAX_SCHEMA_DEPTH) {
                    walkSchema(propertySchema, depth + 1, nextAncestors);
                }
            }
        }
        if (schema.example && typeof schema.example === "object") {
            walkExampleKeys(schema.example, depth);
        }
        for (const combiner of ["allOf", "oneOf", "anyOf"]) {
            if (Array.isArray(schema[combiner])) {
                for (const subSchema of schema[combiner]) {
                    walkSchema(subSchema, depth, nextAncestors);
                }
            }
        }
        if (schema.items && typeof schema.items === "object") {
            walkSchema(schema.items, depth, nextAncestors);
        }
        if (
            schema.additionalProperties &&
            typeof schema.additionalProperties === "object"
        ) {
            walkSchema(schema.additionalProperties, depth, nextAncestors);
        }
    };

    for (const source of [pathItem?.parameters, operation?.parameters]) {
        if (!Array.isArray(source)) continue;
        for (const raw of source) {
            const parameter = resolveLocalRef(root, raw);
            if (!parameter || typeof parameter !== "object") continue;
            add(parameter.name);
            if (
                (parameter.in === "body" || parameter.in === "formData") &&
                parameter.schema
            ) {
                walkSchema(parameter.schema, 0, new Set());
            }
            if (parameter.example && typeof parameter.example === "object") {
                walkExampleKeys(parameter.example, 0);
            }
        }
    }

    const requestBody = resolveLocalRef(root, operation?.requestBody);
    if (requestBody && typeof requestBody === "object") {
        if (requestBody.schema) {
            walkSchema(requestBody.schema, 0, new Set());
        }
        if (requestBody.content && typeof requestBody.content === "object") {
            for (const media of Object.values(requestBody.content)) {
                if (!media || typeof media !== "object") continue;
                if (media.schema) {
                    walkSchema(media.schema, 0, new Set());
                }
                if (media.example && typeof media.example === "object") {
                    walkExampleKeys(media.example, 0);
                }
            }
        }
    }

    return names;
}

function extractServers(spec) {
    if (Array.isArray(spec.servers)) {
        return spec.servers
            .map((server) => {
                if (!server || typeof server !== "object") return null;
                const url = String(server.url ?? "").trim();
                if (!url) return null;
                return {
                    url,
                    description: String(server.description ?? "")
                        .replace(/\s+/g, " ")
                        .trim()
                        .slice(0, 200),
                };
            })
            .filter(Boolean)
            .slice(0, 10);
    }

    // Swagger 2.0: host/basePath/schemes вместо servers.
    if (spec.host || spec.basePath) {
        const schemes = Array.isArray(spec.schemes) ? spec.schemes : ["http"];
        return schemes
            .slice(0, 5)
            .map((scheme) => ({
                url: `${scheme}://${spec.host || ""}${spec.basePath || ""}`,
                description: "",
            }))
            .filter((server) => server.url.length > "://".length);
    }

    return [];
}

function extractSecuritySchemes(spec) {
    const definitions =
        spec.components?.securitySchemes || spec.securityDefinitions || {};
    if (!definitions || typeof definitions !== "object") return [];

    return Object.entries(definitions)
        .map(([name, raw]) => {
            const scheme = resolveLocalRef(spec, raw) || {};
            if (typeof scheme !== "object") return null;
            return {
                name,
                type: String(scheme.type || ""),
                in: scheme.in ? String(scheme.in) : null,
                scheme: scheme.scheme ? String(scheme.scheme) : null,
            };
        })
        .filter(Boolean)
        .sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Разбирает OpenAPI/Swagger-спеку (JSON). Возвращает компактную схему:
 * метаданные, серверы, схемы безопасности, пути, методы и имена параметров.
 * `null` — если это не OpenAPI/Swagger.
 */
export function parseOpenApiSpec(text, options = {}) {
    const { maxPaths = DEFAULT_API.maxSpecPaths } = options;
    let spec;
    try {
        spec = typeof text === "string" ? JSON.parse(text) : text;
    } catch {
        return null;
    }

    if (!spec || typeof spec !== "object" || Array.isArray(spec)) return null;
    if (!spec.openapi && !spec.swagger) return null;
    if (!spec.paths || typeof spec.paths !== "object") return null;

    const info = spec.info && typeof spec.info === "object" ? spec.info : {};
    const pathEntries = [];
    let pathsTotal = 0;
    let operations = 0;
    let parameters = 0;

    for (const [rawPath, rawItem] of Object.entries(spec.paths)) {
        const pathItem = resolveLocalRef(spec, rawItem);
        if (!pathItem || typeof pathItem !== "object") continue;

        const methods = [];
        const parameterNames = [];

        for (const method of HTTP_METHODS) {
            const operation = pathItem[method];
            if (!operation || typeof operation !== "object") continue;
            methods.push(method);
            operations += 1;

            for (const name of collectParameters(
                spec,
                pathItem,
                operation
            )) {
                if (!parameterNames.includes(name)) parameterNames.push(name);
            }
        }

        if (methods.length === 0) continue;
        pathsTotal += 1;
        parameters += parameterNames.length;

        if (pathEntries.length < maxPaths) {
            pathEntries.push({
                path: String(rawPath),
                methods,
                parameters: parameterNames,
            });
        }
    }

    pathEntries.sort((a, b) => a.path.localeCompare(b.path));

    return {
        specVersion: String(spec.openapi || spec.swagger),
        title: String(info.title ?? "")
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 200),
        version: String(info.version ?? "").slice(0, 100),
        description: String(info.description ?? "")
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 500),
        servers: extractServers(spec),
        securitySchemes: extractSecuritySchemes(spec),
        paths: pathEntries,
        stats: {
            paths: pathsTotal,
            operations,
            parameters,
        },
        truncated: pathEntries.length < pathsTotal,
    };
}

function isApiLikePath(pathname) {
    return API_PATH.test(String(pathname || ""));
}

/**
 * Кандидаты для проверки: типовые API-пути, endpoint'ы из JS и API-подобные
 * ссылки/формы краулера. Только same-origin, без дублей и fragment.
 */
export function buildApiCandidates(options = {}) {
    const {
        baseUrl,
        jsEndpoints = [],
        crawl = null,
        commonPaths = DEFAULT_API.commonPaths,
    } = options;

    let origin;
    try {
        origin = new URL(String(baseUrl)).origin;
    } catch {
        return [];
    }

    const candidates = [];
    const seen = new Set();

    const add = (raw, source) => {
        const url = normalizeApiUrl(raw, baseUrl, origin);
        if (!url || seen.has(url)) return;
        seen.add(url);
        const parsed = new URL(url);
        if (STATIC_ASSET_EXT.test(parsed.pathname)) return;
        candidates.push({
            url,
            path: `${parsed.pathname}${parsed.search}`,
            source,
        });
    };

    for (const path of commonPaths) add(path, "common");
    for (const endpoint of jsEndpoints) {
        if (endpoint && endpoint.url) add(endpoint.url, "js");
    }

    const links = Array.isArray(crawl?.links) ? crawl.links : [];
    for (const link of links) {
        try {
            if (!isApiLikePath(new URL(link.to).pathname)) continue;
        } catch {
            continue;
        }
        add(link.to, "crawl-link");
    }

    const forms = Array.isArray(crawl?.forms) ? crawl.forms : [];
    for (const form of forms) {
        try {
            if (!isApiLikePath(new URL(form.action).pathname)) continue;
        } catch {
            continue;
        }
        add(form.action, "crawl-form");
    }

    return candidates;
}

function parseAllowHeader(headers = {}) {
    const raw = headers.allow ?? headers.Allow;
    if (!raw) return [];

    const methods = String(raw)
        .split(",")
        .map((method) => method.trim().toUpperCase())
        .filter((method) => /^[A-Z]+$/.test(method));

    return [...new Set(methods)].slice(0, 10);
}

function isJsonResponse(response) {
    if (/json/i.test(String(response?.contentType || ""))) return true;
    const body = String(response?.body || "").trim();
    return (
        (body.startsWith("{") && body.endsWith("}")) ||
        (body.startsWith("[") && body.endsWith("]"))
    );
}

function summarizeGraphql(json) {
    const schema = json?.data?.__schema ?? json?.__schema;
    if (!schema || typeof schema !== "object") return null;

    const typeName = (type) =>
        type && typeof type === "object" && type.name
            ? String(type.name)
            : null;
    const fields = (type) =>
        Array.isArray(type?.fields)
            ? type.fields.slice(0, 100).map((field) => ({
                  name: String(field?.name ?? ""),
                  args: Array.isArray(field?.args)
                      ? field.args
                            .map((arg) => String(arg?.name ?? ""))
                            .filter(Boolean)
                      : [],
              }))
            : [];

    return {
        queryType: typeName(schema.queryType),
        mutationType: typeName(schema.mutationType),
        subscriptionType: typeName(schema.subscriptionType),
        queries: fields(schema.queryType),
        mutations: fields(schema.mutationType),
        types: Array.isArray(schema.types) ? schema.types.length : 0,
    };
}

function looksLikeGraphql(response, json) {
    if (!response) return false;
    if (json) {
        if (Array.isArray(json.errors) && json.errors.length > 0) return true;
        if (json.data && typeof json.data === "object") return true;
    }

    const body = String(response.body || "");
    const trimmed = body.trimStart();
    const isJsonResponse =
        /json/i.test(String(response.contentType || "")) ||
        trimmed.startsWith("{") ||
        trimmed.startsWith("[");
    return (
        isJsonResponse &&
        response.status < 500 &&
        /graphql|introspection|__schema/i.test(body)
    );
}

function graphqlError(json) {
    if (!Array.isArray(json?.errors) || json.errors.length === 0) return null;
    const message = typeof json.errors[0] === "string"
        ? json.errors[0]
        : json.errors[0]?.message;
    return String(message ?? "").replace(/\s+/g, " ").trim().slice(0, 200) || null;
}

function robotsFromInventory(robots) {
    if (!robots || typeof robots !== "object") return null;
    const rules = [];
    for (const path of Array.isArray(robots.disallow) ? robots.disallow : []) {
        rules.push({ type: "disallow", path: String(path) });
    }
    for (const path of Array.isArray(robots.allow) ? robots.allow : []) {
        rules.push({ type: "allow", path: String(path) });
    }
    return rules.length > 0 ? { rules } : null;
}

function isSpecLikePath(pathname) {
    const clean = String(pathname || "").replace(/\/+$/, "");
    if (!clean) return false;
    const base = clean.split("/").pop() || "";
    const dot = base.lastIndexOf(".");
    const extension = dot >= 0 ? base.slice(dot).toLowerCase() : "";
    if (SPEC_HINT.test(base)) {
        return extension === "" || extension === ".json";
    }
    return extension === ".json" && API_PATH.test(clean);
}

function isGraphqlLikePath(pathname) {
    return String(pathname || "")
        .split("/")
        .some((segment) => GRAPHQL_SEGMENT.test(segment));
}

function collectExtraCandidateInputs(jsEndpoints, crawl) {
    const entries = [];

    for (const endpoint of Array.isArray(jsEndpoints) ? jsEndpoints : []) {
        const raw =
            typeof endpoint === "string"
                ? endpoint
                : endpoint && typeof endpoint === "object"
                ? endpoint.url
                : undefined;
        entries.push({ raw, source: "js" });
    }

    const links = Array.isArray(crawl?.links) ? crawl.links : [];
    for (const link of links) {
        const raw =
            typeof link === "string"
                ? link
                : link && typeof link === "object"
                ? link.to ?? link.url ?? link.href
                : undefined;
        entries.push({ raw, source: "crawl-link" });
    }

    const forms = Array.isArray(crawl?.forms) ? crawl.forms : [];
    for (const form of forms) {
        const raw =
            form && typeof form === "object" ? form.action ?? form.url : form;
        entries.push({ raw, source: "crawl-form" });
    }

    return entries;
}

function collectExtraSpecCandidates({ normalizedBase, origin, jsEndpoints, crawl }) {
    const candidates = [];
    const seen = new Set();

    const add = (raw, source) => {
        if (raw === undefined || raw === null) return;
        const url = normalizeApiUrl(raw, normalizedBase, origin);
        if (!url || seen.has(url)) return;
        let parsed;
        try {
            parsed = new URL(url);
        } catch {
            return;
        }
        if (!isSpecLikePath(parsed.pathname)) return;
        seen.add(url);
        candidates.push({ url, source });
    };

    for (const entry of collectExtraCandidateInputs(jsEndpoints, crawl)) {
        add(entry.raw, entry.source);
    }

    return candidates;
}

function collectExtraGraphqlCandidates({
    normalizedBase,
    origin,
    jsEndpoints,
    crawl,
}) {
    const candidates = [];
    const seen = new Set();

    const add = (raw, source) => {
        if (raw === undefined || raw === null) return;
        const url = normalizeApiUrl(raw, normalizedBase, origin);
        if (!url || seen.has(url)) return;
        let parsed;
        try {
            parsed = new URL(url);
        } catch {
            return;
        }
        if (!isGraphqlLikePath(parsed.pathname)) return;
        seen.add(url);
        candidates.push({ url, source });
    };

    for (const entry of collectExtraCandidateInputs(jsEndpoints, crawl)) {
        add(entry.raw, entry.source);
    }

    return candidates;
}

/**
 * Пассивный API discovery.
 *
 * `fetchPage(url, { method, maxBodyBytes })` должен вернуть
 * `{ status, contentType, headers, body }`. Ошибки отдельных запросов
 * попадают в `errors` и не прерывают обход.
 */
export async function discoverApi(options = {}) {
    const {
        baseUrl,
        fetchPage,
        jsEndpoints = [],
        crawl = null,
        maxCandidates = DEFAULT_API.maxCandidates,
        maxSpecBytes = DEFAULT_API.maxSpecBytes,
        maxSpecPaths = DEFAULT_API.maxSpecPaths,
        introspectGraphql = DEFAULT_API.introspectGraphql,
        respectRobots = DEFAULT_API.respectRobots,
        specPaths = DEFAULT_API.specPaths,
        graphqlPaths = DEFAULT_API.graphqlPaths,
        commonPaths = DEFAULT_API.commonPaths,
        maxExtraSpecPaths = DEFAULT_MAX_EXTRA_SPECS,
        maxExtraGraphqlPaths = DEFAULT_MAX_EXTRA_GRAPHQL,
        now = () => new Date(),
    } = options;

    if (typeof fetchPage !== "function") {
        throw new TypeError("discoverApi: требуется fetchPage(url, options)");
    }

    let start;
    try {
        start = new URL(String(baseUrl));
    } catch {
        throw new TypeError(`discoverApi: некорректный baseUrl: ${baseUrl}`);
    }
    if (start.protocol !== "http:" && start.protocol !== "https:") {
        throw new TypeError("discoverApi: поддерживаются только http/https");
    }

    const origin = start.origin;
    const normalizedBase = normalizeApiUrl(start.toString(), baseUrl, origin);
    const candidateLimit = Math.max(1, Number(maxCandidates) || 1);
    const specByteLimit = Math.max(1024, Number(maxSpecBytes) || 1024);
    const pathLimit = Math.max(1, Number(maxSpecPaths) || 1);

    const errors = [];
    const recordError = (url, err) => {
        if (errors.length >= 50) return;
        errors.push({ url, error: err?.code || err?.message || String(err) });
    };

    const cache = new Map();
    const request = (url, method, maxBytes) => {
        const key = `${method}:${url}`;
        if (cache.has(key)) return cache.get(key);

        const promise = (async () => {
            const response = await fetchPage(url, {
                method,
                maxBodyBytes: maxBytes,
            });
            const headers =
                response?.headers && typeof response.headers === "object"
                    ? response.headers
                    : {};
            return {
                status: Number(response?.status) || 0,
                contentType: String(
                    response?.contentType || headers["content-type"] || ""
                ),
                headers,
                body:
                    typeof response?.body === "string"
                        ? response.body
                        : String(response?.body ?? ""),
            };
        })();

        cache.set(key, promise);
        return promise;
    };

    const robots = respectRobots
        ? robotsFromInventory(crawl?.robots)
        : null;
    const allowed = (url) => !robots || isAllowedByRobots(url, robots);

    const stats = {
        specsFound: 0,
        graphqlFound: 0,
        graphqlIntrospection: 0,
        endpointsProbed: 0,
        endpointsWithMethods: 0,
        skippedRobots: 0,
        errors: 0,
    };

    const openapi = [];
    const seenSpecs = new Set();
    const extraSpecLimit = Number.isFinite(maxExtraSpecPaths)
        ? Math.max(0, Math.floor(maxExtraSpecPaths))
        : DEFAULT_MAX_EXTRA_SPECS;
    const extraGraphqlLimit = Number.isFinite(maxExtraGraphqlPaths)
        ? Math.max(0, Math.floor(maxExtraGraphqlPaths))
        : DEFAULT_MAX_EXTRA_GRAPHQL;

    const trySpec = async (url, source) => {
        if (!url || seenSpecs.has(url)) return;
        seenSpecs.add(url);
        if (!allowed(url)) {
            stats.skippedRobots += 1;
            return;
        }

        let response;
        try {
            response = await request(url, "GET", specByteLimit);
        } catch (err) {
            recordError(url, err);
            return;
        }
        if (response.status < 200 || response.status >= 300) return;

        const parsed = parseOpenApiSpec(response.body, {
            maxPaths: pathLimit,
        });
        if (!parsed) return;

        openapi.push({
            url,
            status: response.status,
            format: "json",
            source,
            ...parsed,
        });
    };

    for (const specPath of specPaths) {
        await trySpec(normalizeApiUrl(specPath, normalizedBase, origin), "path");
    }

    const extraSpecs = collectExtraSpecCandidates({
        normalizedBase,
        origin,
        jsEndpoints,
        crawl,
    })
        .filter((candidate) => !seenSpecs.has(candidate.url))
        .slice(0, extraSpecLimit);
    for (const candidate of extraSpecs) {
        await trySpec(candidate.url, candidate.source);
    }

    const graphql = [];
    const seenGraphql = new Set();

    if (introspectGraphql) {
        const tryGraphql = async (url, source) => {
            if (!url || seenGraphql.has(url)) return;
            seenGraphql.add(url);
            if (!allowed(url)) {
                stats.skippedRobots += 1;
                return;
            }

            const target = new URL(url);
            target.searchParams.set("query", INTROSPECTION_QUERY);

            let response;
            try {
                response = await request(
                    target.toString(),
                    "GET",
                    specByteLimit
                );
            } catch (err) {
                recordError(url, err);
                return;
            }

            const json = tryParseJson(response.body);
            const summary = summarizeGraphql(json);
            if (summary) {
                graphql.push({
                    url,
                    status: response.status,
                    introspection: true,
                    error: null,
                    source,
                    ...summary,
                });
                return;
            }

            if (looksLikeGraphql(response, json)) {
                graphql.push({
                    url,
                    status: response.status,
                    introspection: false,
                    error: graphqlError(json),
                    queryType: null,
                    mutationType: null,
                    subscriptionType: null,
                    queries: [],
                    mutations: [],
                    types: 0,
                    source,
                });
            }
        };

        for (const graphqlPath of graphqlPaths) {
            await tryGraphql(
                normalizeApiUrl(graphqlPath, normalizedBase, origin),
                "path"
            );
        }

        const extraGraphql = collectExtraGraphqlCandidates({
            normalizedBase,
            origin,
            jsEndpoints,
            crawl,
        })
            .filter((candidate) => !seenGraphql.has(candidate.url))
            .slice(0, extraGraphqlLimit);
        for (const candidate of extraGraphql) {
            await tryGraphql(candidate.url, candidate.source);
        }
    }

    const specUrls = new Set(openapi.map((spec) => spec.url));
    const graphqlUrls = new Set(graphql.map((entry) => entry.url));
    const allCandidates = buildApiCandidates({
        baseUrl: normalizedBase,
        jsEndpoints,
        crawl,
        commonPaths,
    });
    const allowedCandidates = allCandidates.filter((candidate) => {
        if (allowed(candidate.url)) return true;
        stats.skippedRobots += 1;
        return false;
    });
    const candidates = allowedCandidates.slice(0, candidateLimit);

    const endpoints = [];
    for (const candidate of candidates) {
        if (specUrls.has(candidate.url) || graphqlUrls.has(candidate.url)) {
            continue;
        }

        let optionsResponse = null;
        try {
            optionsResponse = await request(
                candidate.url,
                "OPTIONS",
                64 * 1024
            );
        } catch (err) {
            recordError(candidate.url, err);
        }

        const allowMethods = parseAllowHeader(optionsResponse?.headers);
        if (
            optionsResponse &&
            optionsResponse.status >= 200 &&
            optionsResponse.status < 400 &&
            allowMethods.length > 0
        ) {
            endpoints.push({
                url: candidate.url,
                source: candidate.source,
                status: optionsResponse.status,
                contentType: optionsResponse.contentType,
                methods: allowMethods,
                json: false,
            });
            continue;
        }

        let response;
        try {
            response = await request(candidate.url, "GET", 256 * 1024);
        } catch (err) {
            recordError(candidate.url, err);
            continue;
        }

        endpoints.push({
            url: candidate.url,
            source: candidate.source,
            status: response.status,
            contentType: response.contentType,
            methods:
                allowMethods.length > 0
                    ? allowMethods
                    : parseAllowHeader(response.headers),
            json: isJsonResponse(response),
        });
    }

    stats.specsFound = openapi.length;
    stats.graphqlFound = graphql.length;
    stats.graphqlIntrospection = graphql.filter(
        (entry) => entry.introspection
    ).length;
    stats.endpointsProbed = endpoints.length;
    stats.endpointsWithMethods = endpoints.filter(
        (endpoint) => endpoint.methods.length > 0
    ).length;
    stats.errors = errors.length;

    return {
        schemaVersion: "1.0",
        generatedAt: now().toISOString(),
        baseUrl: normalizedBase,
        origin,
        settings: {
            maxCandidates: candidateLimit,
            maxSpecBytes: specByteLimit,
            maxSpecPaths: pathLimit,
            maxExtraSpecPaths: extraSpecLimit,
            maxExtraGraphqlPaths: extraGraphqlLimit,
            introspectGraphql: introspectGraphql === true,
            respectRobots: respectRobots === true,
        },
        openapi,
        graphql,
        endpoints,
        stats,
        errors,
        truncated: {
            candidates: allCandidates.length > candidateLimit,
            specs: openapi.some((spec) => spec.truncated),
        },
    };
}

/** Пассивные находки: доступная OpenAPI-схема и GraphQL introspection. */
export function buildApiFindings(api) {
    const findings = [];

    for (const spec of Array.isArray(api?.openapi) ? api.openapi : []) {
        const url = String(spec.url || "");
        if (!url) continue;
        const label = [spec.title, spec.version].filter(Boolean).join(" ");
        findings.push({
            id: `api.openapi.${stableHash(url)}`,
            title: "Публично доступна OpenAPI-схема",
            severity: "low",
            category: "api",
            confidence: "high",
            evidence:
                `${url}: ${label || "без названия"} ` +
                `(${spec.stats?.operations ?? 0} операций)`,
            remediation:
                "Закройте API-документацию в production или вынесите её за аутентификацию; не публикуйте внутренние схемы и серверы.",
            tags: ["api", "openapi", "disclosure"],
        });
    }

    for (
        const endpoint of Array.isArray(api?.graphql) ? api.graphql : []
    ) {
        if (!endpoint.introspection) continue;
        const url = String(endpoint.url || "");
        if (!url) continue;
        findings.push({
            id: `api.graphql-introspection.${stableHash(url)}`,
            title: "GraphQL introspection включён",
            severity: "low",
            category: "api",
            confidence: "high",
            evidence:
                `${url}: queries ${endpoint.queries?.length ?? 0}, ` +
                `mutations ${endpoint.mutations?.length ?? 0}`,
            remediation:
                "Отключите introspection в production и ограничьте схему только необходимыми операциями.",
            tags: ["api", "graphql", "introspection"],
        });
    }

    return findings;
}
