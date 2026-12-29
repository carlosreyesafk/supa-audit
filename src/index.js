// supa-audit — librería: introspección + checks + fuzz + reportes.

export { introspect, loadFixture } from "./introspect.js";
export { runChecks, CHECKS, SEV_ORDER } from "./checks.js";
export { loadConfig, resolveConfig, applyConfig, parseIdList } from "./config.js";
export { runFuzz, fuzzAttempt, detectOwnerColumn, OPS } from "./fuzz.js";
export { renderPgTap, countPgTapTests } from "./pgtap.js";
export { renderText, renderJson, exceedsThreshold } from "./report.js";
export { renderFixSql, detectUidColumn } from "./fix.js";
