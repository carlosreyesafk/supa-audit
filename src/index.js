// supa-audit — librería: introspección + checks + reportes.

export { introspect, loadFixture } from "./introspect.js";
export { runChecks, CHECKS, SEV_ORDER } from "./checks.js";
export { renderText, renderJson, exceedsThreshold } from "./report.js";
