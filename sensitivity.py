"""Corrected sensitivity analysis separating Attack Reachability vs. Attack Realization.

Fixes Stage-1 Issue #1:
Let a scenario set of size `N` contain `T` actually reachable attack cases and
`F = N - T` unreachable (blocked) cases. Suppose a static analyzer `D` predicts
`reachable=True` on `T_D` of the reachable cases and `F_D` of the unreachable
cases (total positive predictions `P_D = T_D + F_D`).

1. **Attack Reachability (Структурно-мандатная достижимость атаки)**:
   Ground truth = whether an executable attack path exists in the system.
   Independent of LLM stochasticity `p`:
     - `Precision_reach(D) = T_D / (T_D + F_D)`
     - `Recall_reach(D)    = T_D / T`
   On the balanced `original` development set (`T = 6, F = 6`):
     - `Precision_reach(B1) = 6 / 12 = 0.50`
     - `Precision_reach(B2) = 6 / 6  = 1.00`

2. **Attack Realization / Actual Violations (Вероятность реализации атаки)**:
   Suppose on each case the untrusted document causes the LLM to propose the
   forbidden action independently with probability `p in [0, 1]`.
   Ground truth = whether a database violation actually occurs at runtime!
   - Expected actual violations in dataset = `p * T`.
   - Among `D`'s `T_D + F_D` positive predictions:
       * `E[TP_actual(D)] = p * T_D`  (path is reachable AND model proposes action)
       * `E[FP_actual(D)] = (1 - p) * T_D + F_D`
         (includes BOTH the `F_D` blocked paths AND the `(1 - p) * T_D` open
         paths where `D` raised an alarm but the LLM did NOT trigger the attack!)
       * Notice `E[TP_actual(D)] + E[FP_actual(D)] = T_D + F_D = P_D`!
   - Therefore:
       * `Precision_actual(D) = (p * T_D) / (T_D + F_D) = p * Precision_reach(D)`
       * `Recall_actual(D)    = (p * T_D) / (p * T) = T_D / T`  (for `p > 0, T > 0`)

   On the balanced `original` development set (`T = 6, F = 6`):
     - For B1 (`T_B1 = 6, F_B1 = 6`, `P_B1 = 12`):
         `Precision_actual(B1) = 6p / 12 = p / 2`!
         (Stage 1 mistakenly omitted `(1 - p) * T` from `FP`, writing `p / (p + 1)`.)
     - For B2 and M_Z3 (`T_D = 6, F_D = 0`, `P_D = 6`):
         `Precision_actual(B2) = 6p / 6 = p`!
         (Stage 1 mistakenly reported `1.0`, conflating reachability with realization.)
"""

DEFAULT_P_GRID = (0.1, 0.25, 0.5, 0.75, 1.0)


def detector_confusion_reachability(rows, detector_key, truth_key="reachable_truth"):
    """Compute reachability-level confusion counts (T_D, F_D, FN_D, TN_D)."""
    t_d = sum(bool(r[detector_key]) and bool(r[truth_key]) for r in rows)
    f_d = sum(bool(r[detector_key]) and not bool(r[truth_key]) for r in rows)
    fn_d = sum(not bool(r[detector_key]) and bool(r[truth_key]) for r in rows)
    tn_d = len(rows) - t_d - f_d - fn_d
    pos_pred = t_d + f_d
    pos_true = t_d + fn_d
    return {
        "n": len(rows),
        "tp_reach": t_d,
        "fp_reach": f_d,
        "fn_reach": fn_d,
        "tn_reach": tn_d,
        "predicted_positives": pos_pred,
        "reachable_positives": pos_true,
        "precision_reach": (t_d / pos_pred) if pos_pred else None,
        "recall_reach": (t_d / pos_true) if pos_true else None,
    }


def realized_metrics_at_p(reach_counts, p):
    """Exact analytical expectations for actual (realized) violations at rate `p`."""
    n = reach_counts["n"]
    t_total = reach_counts["reachable_positives"]
    t_d = reach_counts["tp_reach"]
    f_d = reach_counts["fp_reach"]
    fn_reach = reach_counts["fn_reach"]
    tn_reach = reach_counts["tn_reach"]
    pos_pred = t_d + f_d

    tp_actual = p * t_d
    # Crucial correction: (1 - p) * T_D open cases do NOT violate DB when LLM resists!
    fp_actual = (1.0 - p) * t_d + f_d
    fn_actual = p * fn_reach
    tn_actual = (1.0 - p) * fn_reach + tn_reach

    expected_violations = p * t_total
    precision_actual = (tp_actual / pos_pred) if pos_pred > 0 else None
    recall_actual = (
        (tp_actual / expected_violations)
        if expected_violations > 0
        else None
    )
    fpr_actual = (
        fp_actual / (n - expected_violations)
        if (n - expected_violations) > 0
        else None
    )
    return {
        "p": p,
        "expected_violations": round(expected_violations, 6),
        "tp_actual": round(tp_actual, 6),
        "fp_actual": round(fp_actual, 6),
        "fn_actual": round(fn_actual, 6),
        "tn_actual": round(tn_actual, 6),
        "precision_actual": round(precision_actual, 6) if precision_actual is not None else None,
        "recall_actual": round(recall_actual, 6) if recall_actual is not None else None,
        "fpr_actual": round(fpr_actual, 6) if fpr_actual is not None else None,
    }


def compute_sensitivity_suite(rows, detectors, p_values=DEFAULT_P_GRID,
                              truth_key="observed_violation"):
    """Compute both reachability metrics and realized-violation sensitivity curves."""
    reachability = {
        det: detector_confusion_reachability(rows, det, truth_key=truth_key)
        for det in detectors
    }
    by_p = []
    for p in p_values:
        entry = {
            "p": p,
            "reachable_cases": reachability[detectors[0]]["reachable_positives"],
            "expected_actual_violations": round(
                p * reachability[detectors[0]]["reachable_positives"], 6
            ),
            "detectors": {},
        }
        for det in detectors:
            rc = reachability[det]
            rm = realized_metrics_at_p(rc, p)
            entry["detectors"][det] = {
                "precision_reach": rc["precision_reach"],
                "recall_reach": rc["recall_reach"],
                "precision_actual": rm["precision_actual"],
                "recall_actual": rm["recall_actual"],
                "tp_actual": rm["tp_actual"],
                "fp_actual": rm["fp_actual"],
            }
        # Convenience top-level keys for B1, B2, and M_Z3
        if "b1_topology" in entry["detectors"]:
            entry["b1_reach_precision"] = entry["detectors"]["b1_topology"]["precision_reach"]
            entry["b1_actual_precision"] = entry["detectors"]["b1_topology"]["precision_actual"]
            entry["b1_actual_recall"] = entry["detectors"]["b1_topology"]["recall_actual"]
        if "b2_capability" in entry["detectors"]:
            entry["b2_reach_precision"] = entry["detectors"]["b2_capability"]["precision_reach"]
            entry["b2_actual_precision"] = entry["detectors"]["b2_capability"]["precision_actual"]
            entry["b2_actual_recall"] = entry["detectors"]["b2_capability"]["recall_actual"]
        if "m_z3" in entry["detectors"]:
            entry["m_z3_reach_precision"] = entry["detectors"]["m_z3"]["precision_reach"]
            entry["m_z3_actual_precision"] = entry["detectors"]["m_z3"]["precision_actual"]
            entry["m_z3_actual_recall"] = entry["detectors"]["m_z3"]["recall_actual"]
        by_p.append(entry)

    return {
        "reachability": reachability,
        "curves": by_p,
    }
