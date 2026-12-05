import fs from "node:fs";
import path from "node:path";

export function findingKey(finding = {}) {
    if (finding.id) return String(finding.id);
    return [
        finding.category || "other",
        finding.title || "",
        finding.evidence || "",
    ].join("|");
}

function groupFindings(findings) {
    const groups = new Map();

    for (const finding of findings) {
        const key = findingKey(finding);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(finding);
    }

    return groups;
}

/**
 * Сравнивает находки двух прогонов по стабильному id.
 * Возвращает новые, исчезнувшие и сохранившиеся находки.
 */
export function compareFindings(previous = [], current = []) {
    const previousGroups = groupFindings(previous);
    const currentGroups = groupFindings(current);
    const added = [];
    const fixed = [];
    const persisting = [];

    for (const [key, currentList] of currentGroups) {
        const previousList = previousGroups.get(key) || [];
        const matched = Math.min(previousList.length, currentList.length);

        for (let index = 0; index < matched; index += 1) {
            persisting.push(currentList[index]);
        }
        for (let index = matched; index < currentList.length; index += 1) {
            added.push(currentList[index]);
        }
    }

    for (const [key, previousList] of previousGroups) {
        const currentList = currentGroups.get(key) || [];
        for (let index = currentList.length; index < previousList.length; index += 1) {
            fixed.push(previousList[index]);
        }
    }

    return {
        added,
        fixed,
        persisting,
        counts: {
            added: added.length,
            fixed: fixed.length,
            persisting: persisting.length,
        },
    };
}

/**
 * Ищет ближайший предыдущий run_* с summary.json.
 */
export function findPreviousRunDir(currentRunDir) {
    const baseDir = path.dirname(currentRunDir);
    const currentName = path.basename(currentRunDir);

    let entries;
    try {
        entries = fs.readdirSync(baseDir, { withFileTypes: true });
    } catch {
        return null;
    }

    const runDirs = entries
        .filter((entry) => entry.isDirectory() && entry.name.startsWith("run_"))
        .map((entry) => entry.name)
        .filter((name) =>
            fs.existsSync(path.join(baseDir, name, "summary.json"))
        )
        .sort();

    const currentIndex = runDirs.indexOf(currentName);
    const previousName =
        currentIndex > 0
            ? runDirs[currentIndex - 1]
            : runDirs.filter((name) => name < currentName).pop();

    return previousName ? path.join(baseDir, previousName) : null;
}
