"""Database tables, added feature by feature following the master spreadsheet."""
from app.models.ai import AIExplanation, ChatMessage, PathExplanation
from app.models.audit import AuditLog
from app.models.candidate import Candidate
from app.models.compliance import ComplianceAssessment, ComplianceResult
from app.models.identity import OAuthState, UserIdentity
from app.models.inventory import Asset, Requirement
from app.models.results import Finding, FindingRequirement, RequirementResult
from app.models.run import AnalysisRun
from app.models.snapshot import Snapshot
from app.models.twin import TwinVersion
from app.models.user import User, UserSession

__all__ = ["Candidate", "ComplianceAssessment", "ComplianceResult", "AIExplanation", "PathExplanation", "ChatMessage", "AnalysisRun", "Asset", "AuditLog", "Finding", "FindingRequirement", "Requirement",
           "RequirementResult", "Snapshot", "User", "UserSession", "TwinVersion", "UserIdentity", "OAuthState"]
