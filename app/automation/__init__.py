"""Automation (SOAR): analyse inbound mail that failed SPF/DKIM/DMARC, score it, decide block / release / review.

contract.py  shared types every analyser builds against (ParsedMessage, Signal, Analyzer, TriageResult)
             and the one safe .eml parser. See docs/AUTOMATION_CONTRACT.md.
"""
