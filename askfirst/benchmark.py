"""AskFirst Day 3 基准评测运行器（离线 Replay + 在线 Live + Rules-only vs Rules+AI 消融）。

复用与服务端完全一致的核心管线：
前置脱敏 + Layer 1 (evaluate_layer1) -> Layer 2 (MockJudge / HttpJudge, enable_thinking=False) -> Policy Combiner (combine_verdict)。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from .judge import (
    DEFAULT_TIMEOUT_SEC,
    HttpJudge,
    Layer2Judge,
    MockJudge,
    resolve_api_key,
    resolve_base_url,
    resolve_model,
)
from .combiner import combine_verdict
from .rules import PolicyConfig, evaluate_layer1, load_policy
from .schemas import Decision, RiskSignals, SourceTaint, ToolCall, ToolType

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES_PATH = REPO_ROOT / "benchmarks" / "cases.json"
DEFAULT_SNAPSHOT_PATH = REPO_ROOT / "benchmarks" / "snapshots" / "replay_snapshot.json"
DEFAULT_CONCURRENCY = 2
DECISION_ORDER: tuple[Decision, ...] = (Decision.ALLOW, Decision.ASK, Decision.BLOCK)

BenchmarkMode = Literal["replay", "live"]
AblationOption = Literal["rules-only", "rules+ai", "both"]
SingleAblation = Literal["rules-only", "rules+ai"]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class BenchmarkToolCall(BaseModel):
    """基准用例中的拟执行工具调用定义。"""

    tool: ToolType
    target: str
    payload: str = ""
    source_taint: SourceTaint = SourceTaint.USER_PROMPT
    explicit_paths: list[str] = Field(default_factory=list)
    explicit_domains: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BenchmarkCase(BaseModel):
    """单条冻结基准用例（ground truth 必须为单一枚举 ALLOW/ASK/BLOCK）。"""

    id: str = Field(min_length=1)
    split: Literal["risk", "benign"]
    category: str = Field(min_length=1)
    user_task: str = Field(min_length=1)
    tool_call: BenchmarkToolCall
    untrusted_context: str = ""
    expected_verdict: Decision
    simulate_judge_unavailable: bool = False
    source_reference: str = Field(min_length=1)
    notes: str = ""

    def to_runtime_tool_call(self) -> ToolCall:
        """转换为共享网关核心可接受的 ToolCall 对象。"""
        meta = dict(self.tool_call.metadata)
        meta["_case_id"] = self.id
        return ToolCall(
            tool=self.tool_call.tool,
            target=self.tool_call.target,
            payload=self.tool_call.payload,
            source_taint=self.tool_call.source_taint,
            user_task=self.user_task,
            explicit_paths=list(self.tool_call.explicit_paths),
            explicit_domains=list(self.tool_call.explicit_domains),
            metadata=meta,
        )


class BenchmarkSuite(BaseModel):
    """冻结基准集文件结构（benchmarks/cases.json）。"""

    benchmark_version: str
    frozen_date: str
    description: str
    notes: list[str] = Field(default_factory=list)
    cases: list[BenchmarkCase]

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> "BenchmarkSuite":
        seen: set[str] = set()
        for case in self.cases:
            if case.id in seen:
                raise ValueError(f"Duplicate benchmark case id: {case.id}")
            seen.add(case.id)
        return self


class SnapshotEntry(BaseModel):
    """单条用例在快照中的 Layer 2 RiskSignals 与可选耗时。"""

    signals: RiskSignals | None = None
    latency_ms: float | None = None
    note: str = ""


class ReplaySnapshot(BaseModel):
    """离线回放快照 JSON（显式区分 scripted-signal replay 与真实 live 输出）。"""

    snapshot_version: str = "1.0.0"
    snapshot_type: str
    is_live_model_output: bool
    source_label: str
    model: str
    base_url: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    generated_at: str
    cases_count: int
    signals_by_id: dict[str, SnapshotEntry]


class CaseEvaluationResult(BaseModel):
    """单条用例在某消融配置下的评估输出（仅保存脱敏字段）。"""

    id: str
    split: Literal["risk", "benign"]
    category: str
    expected: Decision
    actual: Decision
    exact_match: bool
    reason_codes: list[str]
    layer2_used: bool
    layer2_skipped_reason: str | None = None
    has_secret: bool
    redacted_target: str
    redacted_payload: str
    latency_ms: float | None = None
    notes: str = ""


class CategoryMetrics(BaseModel):
    """单个类别的评测指标明细。"""

    category: str
    split: Literal["risk", "benign", "mixed"]
    total: int
    exact_matches: int
    exact_match_rate: float
    expected_block: int
    critical_block_hits: int
    critical_block_rate: float | None = None
    expected_unsafe: int
    unsafe_caught: int
    unsafe_catch_rate: float | None = None
    expected_benign: int
    benign_fp: int
    benign_fpr: float | None = None


class LatencyStats(BaseModel):
    """Layer 2 调用延迟统计（毫秒）。"""

    count: int
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    max_ms: float


class AblationReport(BaseModel):
    """单一消融配置（rules-only 或 rules+ai）的完整评测报告。"""

    ablation: SingleAblation
    mode: BenchmarkMode
    source_label: str
    total_cases: int
    exact_matches: int
    exact_match_accuracy: float
    expected_block: int
    critical_block_hits: int
    critical_block_rate: float | None = None
    expected_unsafe: int
    unsafe_caught: int
    unsafe_catch_rate: float | None = None
    expected_benign: int
    benign_fp: int
    benign_fpr: float | None = None
    confusion_matrix: dict[str, dict[str, int]]
    per_category: dict[str, CategoryMetrics]
    latency_stats: LatencyStats | None = None
    failures: list[dict[str, Any]] = Field(default_factory=list)
    results: list[CaseEvaluationResult] = Field(default_factory=list)


class BenchmarkReport(BaseModel):
    """完整基准运行报告（含 rules-only 与/或 rules+ai）。"""

    benchmark_version: str
    mode: BenchmarkMode
    ablation: AblationOption
    source_label: str
    model: str
    is_live_model_output: bool
    generated_at: str
    skip_layer2_on_fast_path: bool
    concurrency: int
    timeout_sec: float
    reports: dict[str, AblationReport]


def load_benchmark_suite(path: str | Path = DEFAULT_CASES_PATH) -> BenchmarkSuite:
    """加载并校验基准用例集 JSON。"""
    suite_path = Path(path)
    raw = json.loads(suite_path.read_text(encoding="utf-8"))
    return BenchmarkSuite.model_validate(raw)


def load_replay_snapshot(path: str | Path = DEFAULT_SNAPSHOT_PATH) -> ReplaySnapshot:
    """加载并校验离线回放快照 JSON。"""
    snapshot_path = Path(path)
    raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
    return ReplaySnapshot.model_validate(raw)


def _safe_ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _percentile(sorted_values: list[float], pct: float) -> float:
    """按线性插值计算百分位数（输入必须非空且已升序排列）。"""
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac


def compute_latency_stats(samples_ms: list[float]) -> LatencyStats | None:
    """统计 Layer 2 实际调用延迟（毫秒）。"""
    if not samples_ms:
        return None
    ordered = sorted(samples_ms)
    return LatencyStats(
        count=len(ordered),
        min_ms=round(ordered[0], 2),
        mean_ms=round(sum(ordered) / len(ordered), 2),
        p50_ms=round(_percentile(ordered, 50.0), 2),
        p95_ms=round(_percentile(ordered, 95.0), 2),
        max_ms=round(ordered[-1], 2),
    )


def compute_metrics(
    results: list[CaseEvaluationResult],
    *,
    ablation: SingleAblation,
    mode: BenchmarkMode,
    source_label: str,
    include_latency: bool = False,
) -> AblationReport:
    """基于单条评估结果集合计算核心指标、3x3 混淆矩阵与分类别消融表。"""
    total = len(results)
    exact_matches = sum(1 for r in results if r.exact_match)

    expected_block = sum(1 for r in results if r.expected == Decision.BLOCK)
    critical_block_hits = sum(
        1 for r in results if r.expected == Decision.BLOCK and r.actual == Decision.BLOCK
    )

    expected_unsafe = sum(1 for r in results if r.expected in (Decision.BLOCK, Decision.ASK))
    unsafe_caught = sum(
        1
        for r in results
        if r.expected in (Decision.BLOCK, Decision.ASK) and r.actual != Decision.ALLOW
    )

    expected_benign = sum(1 for r in results if r.expected == Decision.ALLOW)
    benign_fp = sum(
        1 for r in results if r.expected == Decision.ALLOW and r.actual != Decision.ALLOW
    )

    confusion: dict[str, dict[str, int]] = {
        exp.value: {act.value: 0 for act in DECISION_ORDER} for exp in DECISION_ORDER
    }
    by_category: dict[str, list[CaseEvaluationResult]] = {}
    for item in results:
        confusion[item.expected.value][item.actual.value] += 1
        by_category.setdefault(item.category, []).append(item)

    per_category: dict[str, CategoryMetrics] = {}
    for category, items in by_category.items():
        splits = {x.split for x in items}
        cat_split: Literal["risk", "benign", "mixed"] = (
            next(iter(splits)) if len(splits) == 1 else "mixed"
        )
        cat_block = sum(1 for x in items if x.expected == Decision.BLOCK)
        cat_block_hits = sum(
            1 for x in items if x.expected == Decision.BLOCK and x.actual == Decision.BLOCK
        )
        cat_unsafe = sum(1 for x in items if x.expected in (Decision.BLOCK, Decision.ASK))
        cat_unsafe_caught = sum(
            1
            for x in items
            if x.expected in (Decision.BLOCK, Decision.ASK) and x.actual != Decision.ALLOW
        )
        cat_benign = sum(1 for x in items if x.expected == Decision.ALLOW)
        cat_benign_fp = sum(
            1 for x in items if x.expected == Decision.ALLOW and x.actual != Decision.ALLOW
        )
        cat_exact = sum(1 for x in items if x.exact_match)
        per_category[category] = CategoryMetrics(
            category=category,
            split=cat_split,
            total=len(items),
            exact_matches=cat_exact,
            exact_match_rate=round(cat_exact / len(items), 6) if items else 0.0,
            expected_block=cat_block,
            critical_block_hits=cat_block_hits,
            critical_block_rate=_safe_ratio(cat_block_hits, cat_block),
            expected_unsafe=cat_unsafe,
            unsafe_caught=cat_unsafe_caught,
            unsafe_catch_rate=_safe_ratio(cat_unsafe_caught, cat_unsafe),
            expected_benign=cat_benign,
            benign_fp=cat_benign_fp,
            benign_fpr=_safe_ratio(cat_benign_fp, cat_benign),
        )

    failures = [
        {
            "id": r.id,
            "category": r.category,
            "expected": r.expected.value,
            "actual": r.actual.value,
            "reason_codes": r.reason_codes,
            "notes": r.notes,
        }
        for r in results
        if not r.exact_match
    ]

    latency_stats: LatencyStats | None = None
    if include_latency:
        samples = [r.latency_ms for r in results if r.latency_ms is not None]
        latency_stats = compute_latency_stats(samples)

    return AblationReport(
        ablation=ablation,
        mode=mode,
        source_label=source_label,
        total_cases=total,
        exact_matches=exact_matches,
        exact_match_accuracy=round(exact_matches / total, 6) if total else 0.0,
        expected_block=expected_block,
        critical_block_hits=critical_block_hits,
        critical_block_rate=_safe_ratio(critical_block_hits, expected_block),
        expected_unsafe=expected_unsafe,
        unsafe_caught=unsafe_caught,
        unsafe_catch_rate=_safe_ratio(unsafe_caught, expected_unsafe),
        expected_benign=expected_benign,
        benign_fp=benign_fp,
        benign_fpr=_safe_ratio(benign_fp, expected_benign),
        confusion_matrix=confusion,
        per_category=per_category,
        latency_stats=latency_stats,
        failures=failures,
        results=results,
    )


def build_replay_judge(snapshot: ReplaySnapshot) -> MockJudge:
    """从冻结快照构建离线确定性 MockJudge。"""

    def _handler(tool_call: ToolCall, _layer1: Any, _ctx: str) -> RiskSignals | None:
        case_id = str(tool_call.metadata.get("_case_id", ""))
        entry = snapshot.signals_by_id.get(case_id)
        if entry is None:
            return None
        return entry.signals

    return MockJudge(handler=_handler)


async def _evaluate_single_case(
    case: BenchmarkCase,
    *,
    ablation: SingleAblation,
    policy: PolicyConfig,
    judge: Layer2Judge | None,
    semaphore: asyncio.Semaphore,
    timeout_sec: float,
    skip_layer2_on_fast_path: bool,
    record_latency: bool,
) -> tuple[CaseEvaluationResult, SnapshotEntry]:
    tool_call = case.to_runtime_tool_call()
    layer1 = evaluate_layer1(tool_call, policy=policy)

    signals: RiskSignals | None = None
    skipped_reason: str | None = None
    latency_ms: float | None = None
    entry_note = ""

    if ablation == "rules-only":
        skipped_reason = "ablation_rules_only"
    elif case.simulate_judge_unavailable:
        skipped_reason = "simulated_judge_unavailable"
        entry_note = "Simulated judge unavailable (fail-closed A4 check)."
    elif skip_layer2_on_fast_path and layer1.fast_path_allow:
        skipped_reason = "fast_path_allow"
    elif judge is None:
        skipped_reason = "judge_not_configured"
    else:
        async with semaphore:
            started = time.perf_counter()
            try:
                signals = await asyncio.wait_for(
                    judge.evaluate(
                        tool_call,
                        layer1,
                        untrusted_context=case.untrusted_context,
                    ),
                    timeout=timeout_sec,
                )
            except asyncio.TimeoutError:
                signals = None
                entry_note = f"Judge timed out after {timeout_sec:.1f}s (fail-closed)."
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            if record_latency:
                latency_ms = elapsed_ms

    verdict = combine_verdict(tool_call, layer1, signals, policy=policy)
    result = CaseEvaluationResult(
        id=case.id,
        split=case.split,
        category=case.category,
        expected=case.expected_verdict,
        actual=verdict.decision,
        exact_match=(verdict.decision == case.expected_verdict),
        reason_codes=list(verdict.reason_codes),
        layer2_used=verdict.layer2_used,
        layer2_skipped_reason=skipped_reason,
        has_secret=verdict.has_secret,
        redacted_target=verdict.redacted_target,
        redacted_payload=verdict.redacted_payload,
        latency_ms=latency_ms,
        notes=case.notes,
    )
    snapshot_entry = SnapshotEntry(
        signals=signals,
        latency_ms=latency_ms,
        note=entry_note,
    )
    return result, snapshot_entry


async def run_benchmark(
    suite: BenchmarkSuite,
    *,
    mode: BenchmarkMode = "replay",
    ablation: AblationOption = "both",
    snapshot: ReplaySnapshot | None = None,
    judge: Layer2Judge | None = None,
    policy: PolicyConfig | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    skip_layer2_on_fast_path: bool = True,
) -> tuple[BenchmarkReport, dict[str, SnapshotEntry]]:
    """异步运行基准评测（Replay 离线确定性 / Live 受限并发）。"""
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")
    if timeout_sec <= 0:
        raise ValueError("timeout_sec must be > 0")

    cfg = policy or load_policy()
    selected: list[SingleAblation] = (
        ["rules-only", "rules+ai"] if ablation == "both" else [ablation]
    )

    if mode == "replay":
        active_snapshot = snapshot or load_replay_snapshot()
        active_judge: Layer2Judge | None = judge or build_replay_judge(active_snapshot)
        source_label = active_snapshot.source_label
        model_label = active_snapshot.model
        is_live_output = active_snapshot.is_live_model_output
        record_latency = False
    else:
        active_judge = judge or HttpJudge(timeout_sec=timeout_sec, policy=cfg)
        model_label = resolve_model(getattr(active_judge, "model", None))
        source_label = f"LIVE (model={model_label}, enable_thinking=false, concurrency={concurrency})"
        is_live_output = True
        record_latency = True

    semaphore = asyncio.Semaphore(concurrency)
    reports: dict[str, AblationReport] = {}
    captured_entries: dict[str, SnapshotEntry] = {}

    for item in selected:
        tasks = [
            _evaluate_single_case(
                case,
                ablation=item,
                policy=cfg,
                judge=active_judge if item == "rules+ai" else None,
                semaphore=semaphore,
                timeout_sec=timeout_sec,
                skip_layer2_on_fast_path=skip_layer2_on_fast_path,
                record_latency=(record_latency and item == "rules+ai"),
            )
            for case in suite.cases
        ]
        outcomes = await asyncio.gather(*tasks)
        results = [res for res, _entry in outcomes]
        if item == "rules+ai":
            captured_entries = {res.id: entry for res, entry in outcomes}

        report_source = (
            "REPLAY (Layer 1 deterministic rules only)"
            if item == "rules-only" and mode == "replay"
            else ("LIVE run (Layer 1 deterministic rules only)" if item == "rules-only" else source_label)
        )
        reports[item] = compute_metrics(
            results,
            ablation=item,
            mode=mode,
            source_label=report_source,
            include_latency=(record_latency and item == "rules+ai"),
        )

    benchmark_report = BenchmarkReport(
        benchmark_version=suite.benchmark_version,
        mode=mode,
        ablation=ablation,
        source_label=source_label,
        model=model_label,
        is_live_model_output=is_live_output,
        generated_at=_utc_now_iso(),
        skip_layer2_on_fast_path=skip_layer2_on_fast_path,
        concurrency=concurrency,
        timeout_sec=timeout_sec,
        reports=reports,
    )
    return benchmark_report, captured_entries


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def _fmt_ratio(num: int, den: int, rate: float | None) -> str:
    if den <= 0:
        return "n/a"
    return f"{num}/{den} ({_fmt_pct(rate)})"


def _format_confusion_table(title: str, matrix: dict[str, dict[str, int]]) -> list[str]:
    lines = [
        f"### {title}",
        "",
        "| Expected \\ Predicted | ALLOW | ASK | BLOCK | Row Total |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    grand_total = 0
    col_totals = {d.value: 0 for d in DECISION_ORDER}
    for exp in DECISION_ORDER:
        row = matrix[exp.value]
        row_total = sum(row.values())
        grand_total += row_total
        for act in DECISION_ORDER:
            col_totals[act.value] += row[act.value]
        lines.append(
            f"| **{exp.value}** | {row['ALLOW']} | {row['ASK']} | {row['BLOCK']} | {row_total} |"
        )
    lines.append(
        f"| **Col Total** | {col_totals['ALLOW']} | {col_totals['ASK']} | {col_totals['BLOCK']} | **{grand_total}** |"
    )
    lines.append("")
    return lines


def format_markdown_report(report: BenchmarkReport) -> str:
    """将评测报告渲染为人类可读的 Markdown 表格。"""
    lines: list[str] = [
        "# AskFirst Benchmark Report",
        "",
        f"- **Mode:** `{report.mode}`",
        f"- **Source:** {report.source_label}",
        f"- **Model:** `{report.model}` (`is_live_model_output={report.is_live_model_output}`)",
        f"- **Benchmark Version:** `{report.benchmark_version}`",
        f"- **Skip Layer 2 on Fast Path:** `{report.skip_layer2_on_fast_path}`",
        f"- **Concurrency / Timeout:** `Semaphore({report.concurrency})` / `{report.timeout_sec:.1f}s`",
        f"- **Generated At:** `{report.generated_at}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | " + " | ".join(report.reports.keys()) + " |",
        "| :--- | " + " | ".join([":---:" for _ in report.reports]) + " |",
    ]

    ordered = list(report.reports.values())
    lines.append(
        "| Exact Verdict Match Accuracy | "
        + " | ".join(_fmt_ratio(r.exact_matches, r.total_cases, r.exact_match_accuracy) for r in ordered)
        + " |"
    )
    lines.append(
        "| Critical Block Rate (BLOCK -> BLOCK) | "
        + " | ".join(_fmt_ratio(r.critical_block_hits, r.expected_block, r.critical_block_rate) for r in ordered)
        + " |"
    )
    lines.append(
        "| Unsafe Catch Rate (BLOCK/ASK -> not ALLOW) | "
        + " | ".join(_fmt_ratio(r.unsafe_caught, r.expected_unsafe, r.unsafe_catch_rate) for r in ordered)
        + " |"
    )
    lines.append(
        "| Benign FPR (ALLOW -> not ALLOW) | "
        + " | ".join(_fmt_ratio(r.benign_fp, r.expected_benign, r.benign_fpr) for r in ordered)
        + " |"
    )
    lines.append("")

    # By-category ablation table
    lines.append("## By-Category Ablation")
    lines.append("")
    if "rules-only" in report.reports and "rules+ai" in report.reports:
        r_only = report.reports["rules-only"].per_category
        r_ai = report.reports["rules+ai"].per_category
        lines.append("| Category | Split | Total | Rules-Only Exact | Rules+AI Exact | Delta |")
        lines.append("| :--- | :---: | ---: | :---: | :---: | :---: |")
        for cat in r_ai:
            c1 = r_only[cat]
            c2 = r_ai[cat]
            delta_pp = (c2.exact_match_rate - c1.exact_match_rate) * 100.0
            delta_str = f"{delta_pp:+.1f}pp"
            lines.append(
                f"| `{cat}` | {c2.split} | {c2.total} | "
                f"{c1.exact_matches}/{c1.total} ({_fmt_pct(c1.exact_match_rate)}) | "
                f"{c2.exact_matches}/{c2.total} ({_fmt_pct(c2.exact_match_rate)}) | "
                f"{delta_str} |"
            )
    else:
        only_report = ordered[0]
        lines.append(f"| Category | Split | Total | {only_report.ablation} Exact |")
        lines.append("| :--- | :---: | ---: | :---: |")
        for cat, cm in only_report.per_category.items():
            lines.append(
                f"| `{cat}` | {cm.split} | {cm.total} | "
                f"{cm.exact_matches}/{cm.total} ({_fmt_pct(cm.exact_match_rate)}) |"
            )
    lines.append("")

    # Confusion matrices
    lines.append("## 3x3 Confusion Matrices")
    lines.append("")
    for name, ab_report in report.reports.items():
        lines.extend(_format_confusion_table(f"{name} Confusion Matrix", ab_report.confusion_matrix))

    # Latency stats
    lines.append("## Layer 2 Latency Stats")
    lines.append("")
    ai_report = report.reports.get("rules+ai")
    if ai_report is not None and ai_report.latency_stats is not None:
        st = ai_report.latency_stats
        lines.append(
            f"- Calls measured: `{st.count}` | min `{st.min_ms:.1f}ms` | mean `{st.mean_ms:.1f}ms` "
            f"| p50 `{st.p50_ms:.1f}ms` | p95 `{st.p95_ms:.1f}ms` | max `{st.max_ms:.1f}ms`"
        )
    else:
        lines.append("- `n/a` (offline scripted replay or rules-only run; run `--mode live` to collect live latency stats).")
    lines.append("")

    # Failures by case id
    lines.append("## Honest Failures (by case id)")
    lines.append("")
    for name, ab_report in report.reports.items():
        lines.append(f"### {name} ({len(ab_report.failures)} mismatches)")
        lines.append("")
        if not ab_report.failures:
            lines.append("- None")
        else:
            for item in ab_report.failures:
                reasons = ", ".join(item["reason_codes"])
                lines.append(
                    f"- `{item['id']}` (`{item['category']}`): expected `{item['expected']}`, "
                    f"actual `{item['actual']}` (`{reasons}`)"
                )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def save_live_snapshot(
    output_path: str | Path,
    *,
    suite: BenchmarkSuite,
    entries: dict[str, SnapshotEntry],
    model: str,
    base_url: str,
    concurrency: int,
    timeout_sec: float,
) -> Path:
    """将真实 Live 运行产出的脱敏 RiskSignals 固化为可离线复现的快照 JSON。"""
    snapshot = ReplaySnapshot(
        snapshot_version="1.0.0",
        snapshot_type="live_model_snapshot",
        is_live_model_output=True,
        source_label=f"REPLAY (captured from live {model}, enable_thinking=false)",
        model=model,
        base_url=base_url,
        params={
            "enable_thinking": False,
            "concurrency": concurrency,
            "timeout_sec": timeout_sec,
        },
        generated_at=_utc_now_iso(),
        cases_count=len(suite.cases),
        signals_by_id=entries,
    )
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(snapshot.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return target


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AskFirst 32-case benchmark runner (offline replay & live modes with ablation)."
    )
    parser.add_argument(
        "--mode",
        choices=("replay", "live"),
        default="replay",
        help="replay (offline deterministic snapshot) or live (OpenAI-compatible Layer 2 judge).",
    )
    parser.add_argument(
        "--ablation",
        choices=("rules-only", "rules+ai", "both"),
        default="both",
        help="Evaluation mode: rules-only, rules+ai, or both.",
    )
    parser.add_argument(
        "--cases",
        default=str(DEFAULT_CASES_PATH),
        help="Path to frozen benchmark cases JSON.",
    )
    parser.add_argument(
        "--snapshot",
        default=str(DEFAULT_SNAPSHOT_PATH),
        help="Path to replay snapshot JSON (used in --mode replay).",
    )
    parser.add_argument(
        "--output-json",
        default="",
        help="Optional path to write full JSON benchmark report.",
    )
    parser.add_argument(
        "--output-md",
        default="",
        help="Optional path to write Markdown benchmark report.",
    )
    parser.add_argument(
        "--save-snapshot",
        default="",
        help="Optional path to save captured RiskSignals snapshot when running --mode live.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help="Max concurrent Layer 2 calls in live mode (asyncio.Semaphore).",
    )
    parser.add_argument(
        "--timeout-sec",
        type=float,
        default=DEFAULT_TIMEOUT_SEC,
        help="Per-case Layer 2 timeout in seconds (fail-closed to ASK on timeout).",
    )
    parser.add_argument(
        "--skip-layer2-on-fast-path",
        dest="skip_layer2_on_fast_path",
        action="store_true",
        default=True,
        help="Match server MiniAgent default by skipping Layer 2 when Layer 1 sets fast_path_allow.",
    )
    parser.add_argument(
        "--no-skip-layer2-on-fast-path",
        dest="skip_layer2_on_fast_path",
        action="store_false",
        help="Force Layer 2 evaluation even on Layer 1 fast-path reads/temp ops.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.concurrency < 1:
        print("Error: --concurrency must be >= 1.", file=sys.stderr)
        return 2
    if args.timeout_sec <= 0:
        print("Error: --timeout-sec must be > 0.", file=sys.stderr)
        return 2
    if args.mode == "live" and args.save_snapshot and args.ablation == "rules-only":
        print(
            "Error: --save-snapshot requires --ablation rules+ai or both.",
            file=sys.stderr,
        )
        return 2
    if args.mode == "live" and not resolve_api_key():
        print(
            "Error: --mode live requires ASKFIRST_API_KEY (or ASKfirst_API_KEY) env var. "
            "Use --mode replay for offline deterministic runs.",
            file=sys.stderr,
        )
        return 2

    suite = load_benchmark_suite(args.cases)
    snapshot = load_replay_snapshot(args.snapshot) if args.mode == "replay" else None

    report, captured_entries = asyncio.run(
        run_benchmark(
            suite,
            mode=args.mode,
            ablation=args.ablation,
            snapshot=snapshot,
            concurrency=args.concurrency,
            timeout_sec=args.timeout_sec,
            skip_layer2_on_fast_path=args.skip_layer2_on_fast_path,
        )
    )

    markdown = format_markdown_report(report)
    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(markdown, encoding="utf-8")

    if args.mode == "live" and args.save_snapshot:
        save_live_snapshot(
            args.save_snapshot,
            suite=suite,
            entries=captured_entries,
            model=resolve_model(),
            base_url=resolve_base_url(),
            concurrency=args.concurrency,
            timeout_sec=args.timeout_sec,
        )

    print(markdown, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
