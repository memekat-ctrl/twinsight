"""Compliance analysis: deterministic Python checks of a twin version's uploaded configuration text
against selected benchmark recommendations.

Independent of the forwarding engine: it reads the version's original configuration files, never
a staged or edited copy, and it can run whether or not a network analysis exists. A result describes
the uploaded configuration text only — never the device's effective (live) settings.
"""
