"""The fuzzing engine: scheduler, feedback, oracles, triage and rte_flow.

- :mod:`pmdfuzz.sched` — link groups, sessions, campaigns
- :mod:`pmdfuzz.feedback` — coverage, anomaly and shape trackers, seed choice
- :mod:`pmdfuzz.oracle` — wire reference model, diffing, anomaly rules
- :mod:`pmdfuzz.triage` — confirm, minimize, bundle
- :mod:`pmdfuzz.flow` — rte_flow rules for 24.11
"""

from .model import (ACTION_LAYOUT, ACTION_TYPES, FlowAction, FlowItem, FlowRule,
                    HINIC3_ACTIONS, HINIC3_ITEMS, ITEM_LAYOUT, ITEM_TYPES,
                    action, describe, from_blob, item, rule_from_dict, to_blob)
from .gen import random_rule
from .mut import mutate_rule
from .ops import destroy_op, flush_op, handles_from, query_op, to_ops

__all__ = [
    "ACTION_LAYOUT", "ACTION_TYPES", "FlowAction", "FlowItem", "FlowRule",
    "HINIC3_ACTIONS", "HINIC3_ITEMS", "ITEM_LAYOUT", "ITEM_TYPES",
    "action", "describe", "from_blob", "item", "rule_from_dict", "to_blob",
    "random_rule", "mutate_rule",
    "destroy_op", "flush_op", "handles_from", "query_op", "to_ops",
]
