"""ai_sanity - the AI/LLM "sanity check" engine shared by EverydayAI-Handler (manual, step by step) and EverydayAI-Shield (continuous).

One copy of this package is kept in UI_Style_Template and copied unchanged into each app (see README.md here). Standard library only.

Compatibility contract (change one of these and every app that carries a copy must be re-tested):
  RECORD_CONTRACT   the activity-row layout this engine reads (the Handler's activity.FIELDS). Adding a row field is
                    compatible; renaming or removing one is not and needs a new number.
  SIGNATURE_SCHEMA  the layout of a signature file (signatures/Snn.toml). A new optional key is compatible.
  AI_SANITY_VERSION the version of the code. MAJOR = a contract changed, MINOR = a feature, PATCH = a fix.
"""
AI_SANITY_VERSION = "0.4.0"
RECORD_CONTRACT = 1
SIGNATURE_SCHEMA = 1
