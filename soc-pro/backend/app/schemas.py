"""Request validation models. Every write endpoint goes through one of these."""
import re
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

IndicatorType = Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]
Severity = Literal["low", "medium", "high", "critical"]
Role = Literal["admin", "analyst", "viewer"]
FeedFormat = Literal["plaintext", "urlhaus_csv", "feodo_json", "threatfox_json"]
RelationType = Literal["related_to", "resolves_to", "hosts", "downloads", "communicates_with", "drops", "same_campaign"]
Provider = Literal["virustotal", "abuseipdb", "abusech", "otx"]

_EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,63}$")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _email(value: str) -> str:
    value = value.strip().lower()
    if not _EMAIL.match(value):
        raise ValueError("invalid email address")
    return value


class LoginIn(Strict):
    email: str = Field(max_length=255)
    password: str = Field(min_length=1, max_length=256)

    _v = field_validator("email")(_email)


class UserCreate(Strict):
    email: str = Field(max_length=255)
    full_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=256)
    role: Role = "analyst"

    _v = field_validator("email")(_email)


class UserUpdate(Strict):
    full_name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    role: Optional[Role] = None
    is_active: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=12, max_length=256)


class PasswordChange(Strict):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class PreferencesIn(Strict):
    notify_in_app: Optional[bool] = None
    notify_email: Optional[bool] = None
    min_severity: Optional[Severity] = None


class AnalyzeIn(Strict):
    value: str = Field(min_length=1, max_length=2100)
    type: Optional[IndicatorType] = None


class NoteIn(Strict):
    body: str = Field(min_length=1, max_length=10_000)


class RelationshipIn(Strict):
    target_value: str = Field(min_length=1, max_length=2100)
    target_type: Optional[IndicatorType] = None
    relation_type: RelationType = "related_to"
    note: Optional[str] = Field(default=None, max_length=500)


class FeedCreate(Strict):
    name: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9 ._-]+$")
    description: Optional[str] = Field(default=None, max_length=500)
    url: str = Field(min_length=12, max_length=1024)
    format: FeedFormat
    asserted_verdict: Literal["malicious", "suspicious"] = "malicious"
    interval_minutes: int = Field(default=60, ge=5, le=10_080)
    enabled: bool = True

    @field_validator("url")
    @classmethod
    def _https(cls, value: str) -> str:
        if not value.lower().startswith("https://"):
            raise ValueError("feed URL must use https://")
        if re.search(r"\s", value):
            raise ValueError("feed URL must not contain whitespace")
        return value


class FeedUpdate(Strict):
    description: Optional[str] = Field(default=None, max_length=500)
    url: Optional[str] = Field(default=None, min_length=12, max_length=1024)
    format: Optional[FeedFormat] = None
    asserted_verdict: Optional[Literal["malicious", "suspicious"]] = None
    interval_minutes: Optional[int] = Field(default=None, ge=5, le=10_080)
    enabled: Optional[bool] = None

    @field_validator("url")
    @classmethod
    def _https(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and (not value.lower().startswith("https://") or re.search(r"\s", value)):
            raise ValueError("feed URL must use https:// and contain no whitespace")
        return value


class AlertAction(Strict):
    note: Optional[str] = Field(default=None, max_length=5000)
    create_case: bool = False
    investigation_id: Optional[int] = Field(default=None, ge=1)


class InvestigationCreate(Strict):
    title: str = Field(min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=20_000)
    priority: Severity = "medium"
    assignee_id: Optional[int] = Field(default=None, ge=1)
    indicator_ids: List[int] = Field(default_factory=list, max_length=500)
    alert_id: Optional[int] = Field(default=None, ge=1)


class InvestigationUpdate(Strict):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=20_000)
    status: Optional[Literal["open", "in_progress", "closed"]] = None
    priority: Optional[Severity] = None
    assignee_id: Optional[int] = Field(default=None, ge=1)  # explicit null unassigns


class CaseIndicatorIn(Strict):
    indicator_id: int = Field(ge=1)


class CredentialIn(Strict):
    api_key: str = Field(min_length=8, max_length=512, pattern=r"^[\x21-\x7e]+$")
