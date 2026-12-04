const SEVERITY_WEIGHTS = {
  critical: 22,
  high: 14,
  medium: 8,
  low: 4,
};

const BENCHMARK_VERSION = "CIS Docker Benchmark v1.6.0";

/**
 * Computes severity counts and a quantitative 0-100 CIS compliance score.
 * Uses a smooth exponential decay curve so every remediated finding produces
 * measurable score uplift while 0 findings yields 100.
 */
function calculateComplianceMetrics(findings = []) {
  const breakdown = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  let penalty = 0;
  for (const item of findings) {
    const sev = String(item.severity || "low").toLowerCase();
    if (Object.prototype.hasOwnProperty.call(breakdown, sev)) {
      breakdown[sev] += 1;
      penalty += SEVERITY_WEIGHTS[sev];
    } else {
      breakdown.low += 1;
      penalty += SEVERITY_WEIGHTS.low;
    }
  }

  const score =
    findings.length === 0
      ? 100
      : Math.max(1, Math.min(99, Math.round(100 * Math.exp(-penalty / 75))));

  const grade =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  return {
    benchmark: BENCHMARK_VERSION,
    score,
    grade,
    penalty,
    summary: {
      total: findings.length,
      ...breakdown,
    },
  };
}

module.exports = {
  BENCHMARK_VERSION,
  SEVERITY_WEIGHTS,
  calculateComplianceMetrics,
};
