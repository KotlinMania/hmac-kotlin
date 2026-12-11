# Immediate Actions - High-Value Files

Based on AST analysis, here are the concrete next steps.

## Summary

- **Files Present:** 2/3 (66.7%)
- **Function parity:** 14/15 matched (target 17) — 93.3%
- **Class/type parity:** 5/9 matched (target 5) — 55.6%
- **Combined symbol parity:** 19/24 matched (target 22) — 79.2%
- **Average inline-code cosine:** 0.26 (function body across 2 matched files)
- **Average documentation cosine:** 1.00 (doc text across 2 matched files)
- **Cheat-zeroed Files:** 0
- **Critical Issues:** 2 files with <0.60 function similarity
- **Needs Review:** 0 files with 0.60-0.84 function similarity
- **Excellent:** 0 files with >=0.85 function similarity

## Priority 1: Fix Incomplete High-Dependency Files

No incomplete high-dependency files detected.

## Priority 2: Port Missing High-Value Files

Critical missing files (>10 dependencies):

No missing high-value files detected.

## Detailed Work Items

Every matched file is listed below with function and type symbol parity.

### 1. optim

- **Target:** `optim.Optim`
- **Similarity:** 0.24
- **Dependents:** 0
- **Priority Score:** 31407.6
- **Functions:** 7/8 matched
- **Missing functions:** `write_alg_name`
- **Types:** 4/6 matched (target 4)
- **Missing types:** `BlockSize`, `OutputSize`

### 2. simple

- **Target:** `simple.Simple`
- **Similarity:** 0.28
- **Dependents:** 0
- **Priority Score:** 21007.2
- **Functions:** 7/7 matched (target 9)
- **Missing functions:** _none_
- **Types:** 1/3 matched (target 1)
- **Missing types:** `KeySize`, `OutputSize`

## Success Criteria

For each file to be considered "complete":
- **Similarity ≥ 0.85** (Excellent threshold)
- All public APIs ported
- All tests ported
- Documentation ported
- port-lint header present

## Reexport / Wiring Modules

These files match `reexport_modules` patterns in `.ast_distance_config.json`. They are filtered out of
normal priority and missing-file ladders because they are wiring
modules, not direct logic ports. Consult them for call-site routing;
do not treat them as the next implementation target by default.

### Missing

| Source | Expected target | Deps | Source path | Expected path |
|--------|-----------------|------|-------------|---------------|
| `lib` | `Lib` | 0 | `lib.rs` | `Lib.kt` |

