"""Python model of the hinic3 receive completion entries.

The no-hardware backend injects these into the PMD's receive path
(``FZ_ROLE_INJECT`` cases carry them as ``HwDesc`` objects). See
:mod:`pmdfuzz.mock.cqe` for the layouts and their derivation from the driver
source.
"""

from .cqe import (BIG_ENDIAN, COMPACT_FIELDS, COMPACT_SIZE_8, COMPACT_SIZE_16,
                  COMPACT_STRUCT_SIZE, Cqe, FIELDS, FORMS, FORM_COMPACT,
                  FORM_SEPARATE, FORM_SEP_COMPACT, Field, SEPARATE_FIELDS,
                  SEPARATE_FIELDS_SIZE, SEPARATE_SLOT_SIZE, build, describe,
                  expected_ptype, fields_read, form_from_eal_extra, pack,
                  pmd_view, ptype_for_compact, ptype_for_separate,
                  segments_needed, unpack, zero)
from .gen import (DEFAULT_BUF_LEN, boundary, boundary_table, checksum_matrix,
                  fill, not_done, random_valid, rx_buf_len, valid)
from .mut import (MUTATORS, boundary_field, cross_inconsistency, flip_bit,
                  flip_field_bit, mutate, mutate_fields, mutate_raw, raw_extend,
                  raw_flip, raw_truncate)

__all__ = [
    "BIG_ENDIAN", "COMPACT_FIELDS", "COMPACT_SIZE_8", "COMPACT_SIZE_16",
    "COMPACT_STRUCT_SIZE", "Cqe", "FIELDS", "FORMS", "FORM_COMPACT",
    "FORM_SEPARATE", "FORM_SEP_COMPACT", "Field", "SEPARATE_FIELDS",
    "SEPARATE_FIELDS_SIZE", "SEPARATE_SLOT_SIZE", "build", "describe",
    "expected_ptype", "fields_read", "form_from_eal_extra", "pack", "pmd_view",
    "ptype_for_compact", "ptype_for_separate", "segments_needed", "unpack", "zero",
    "DEFAULT_BUF_LEN", "boundary", "boundary_table", "checksum_matrix", "fill",
    "not_done", "random_valid", "rx_buf_len", "valid",
    "MUTATORS", "boundary_field", "cross_inconsistency", "flip_bit",
    "flip_field_bit", "mutate", "mutate_fields", "mutate_raw", "raw_extend",
    "raw_flip", "raw_truncate",
]
