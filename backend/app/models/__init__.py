import enum
import uuid
from datetime import datetime, timezone
from typing import List, Optional
from sqlalchemy import (
    Column, String, Boolean, Integer, Float, DateTime, ForeignKey,
    Text, Enum as SQLEnum, JSON, Table, Index, UniqueConstraint
)
from sqlalchemy.orm import DeclarativeBase, relationship

def utc_now():
    return datetime.now(timezone.utc)

def generate_uuid():
    return str(uuid.uuid4())

class Base(DeclarativeBase):
    pass

# System Roles Enum
class SystemRole(str, enum.Enum):
    ADMINISTRATOR = "Administrator"
    SOC_ANALYST = "SOC Analyst"
    IT_TECHNICIAN = "IT Technician"
    VIEWER = "Viewer"

# User - Role Many-to-Many Association
user_roles = Table(
    "user_roles",
    Base.metadata,
    Column("user_id", String, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", String, ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
)

# Role - Permission Association
role_permissions = Table(
    "role_permissions",
    Base.metadata,
    Column("role_id", String, ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
    Column("permission_id", String, ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)
)

class Role(Base):
    __tablename__ = "roles"

    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, unique=True, nullable=False, index=True)
    description = Column(String, nullable=True)
    is_default = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    permissions = relationship("Permission", secondary=role_permissions, back_populates="roles")
    users = relationship("User", secondary=user_roles, back_populates="roles")

class Permission(Base):
    __tablename__ = "permissions"

    id = Column(String, primary_key=True, default=generate_uuid)
    code = Column(String, unique=True, nullable=False, index=True)  # e.g. "assets:read", "alerts:manage"
    name = Column(String, nullable=False)
    category = Column(String, nullable=False)  # e.g. "Assets", "Alerts", "Users"
    description = Column(String, nullable=True)

    roles = relationship("Role", secondary=role_permissions, back_populates="permissions")

class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=generate_uuid)
    username = Column(String, unique=True, nullable=False, index=True)
    email = Column(String, unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    is_superuser = Column(Boolean, default=False)
    totp_secret = Column(String, nullable=True)
    totp_enabled = Column(Boolean, default=False)
    last_login = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    roles = relationship("Role", secondary=user_roles, back_populates="users")
    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")
    login_history = relationship("LoginHistory", back_populates="user", cascade="all, delete-orphan")
    assigned_incidents = relationship("Incident", back_populates="assigned_user")
    assigned_alerts = relationship("Alert", back_populates="assigned_user")

class UserSession(Base):
    __tablename__ = "sessions"

    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    session_token = Column(String, unique=True, nullable=False, index=True)
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    user = relationship("User", back_populates="sessions")

class LoginHistory(Base):
    __tablename__ = "login_history"

    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    username = Column(String, nullable=False)
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    success = Column(Boolean, nullable=False)
    failure_reason = Column(String, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=utc_now)

    user = relationship("User", back_populates="login_history")

class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token = Column(String, unique=True, nullable=False, index=True)
    is_used = Column(Boolean, default=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

# Asset Management Models
class AssetCategory(str, enum.Enum):
    LINUX_SERVER = "Linux Server"
    WINDOWS_SERVER = "Windows Server"
    WORKSTATION = "Workstation"
    ROUTER = "Router"
    SWITCH = "Switch"
    FIREWALL = "Firewall"
    VIRTUAL_MACHINE = "Virtual Machine"
    OTHER = "Other"

class AssetStatus(str, enum.Enum):
    ONLINE = "Online"
    OFFLINE = "Offline"
    WARNING = "Warning"
    CRITICAL = "Critical"
    MAINTENANCE = "Maintenance"

class AssetCriticality(str, enum.Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class Asset(Base):
    is_demo = Column(Boolean, nullable=False, default=False, index=True)
    __tablename__ = "assets"

    id = Column(String, primary_key=True, default=generate_uuid)
    hostname = Column(String, nullable=False, index=True)
    ip_address = Column(String, nullable=False, index=True)
    mac_address = Column(String, nullable=True)
    os_name = Column(String, nullable=True)
    os_version = Column(String, nullable=True)
    category = Column(SQLEnum(AssetCategory), nullable=False, default=AssetCategory.LINUX_SERVER)
    manufacturer = Column(String, nullable=True)
    location = Column(String, nullable=True)
    department = Column(String, nullable=True)
    assigned_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    criticality = Column(SQLEnum(AssetCriticality), default=AssetCriticality.MEDIUM)
    status = Column(SQLEnum(AssetStatus), default=AssetStatus.ONLINE)
    agent_installed = Column(Boolean, default=False)
    agent_status = Column(String, default="Not Installed")
    last_heartbeat = Column(DateTime(timezone=True), nullable=True)
    tags = Column(JSON, default=list)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    metrics = relationship("SystemMetric", back_populates="asset", cascade="all, delete-orphan")
    events = relationship("SecurityEvent", back_populates="asset")
    alerts = relationship("Alert", back_populates="asset")
    incidents = relationship("IncidentAsset", back_populates="asset")
    agent = relationship("Agent", back_populates="asset", uselist=False)

class AssetRelationship(Base):
    __tablename__ = "asset_relationships"

    id = Column(String, primary_key=True, default=generate_uuid)
    source_asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    target_asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    relationship_type = Column(String, nullable=False, default="connects_to")  # e.g. "connects_to", "hosts", "depends_on"
    notes = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

class Agent(Base):
    __tablename__ = "agents"

    id = Column(String, primary_key=True, default=generate_uuid)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), unique=True, nullable=False)
    agent_key = Column(String, unique=True, nullable=False, index=True)
    hostname = Column(String, nullable=False)
    os = Column(String, nullable=False)
    version = Column(String, nullable=False)
    interval_seconds = Column(Integer, default=15)
    status = Column(String, default="active")  # active, revoked, inactive
    last_seen = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    asset = relationship("Asset", back_populates="agent")

class AgentEnrollmentToken(Base):
    __tablename__ = "agent_enrollment_tokens"

    id = Column(String, primary_key=True, default=generate_uuid)
    token = Column(String, unique=True, nullable=False, index=True)
    created_by_id = Column(String, ForeignKey("users.id"), nullable=False)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    is_used = Column(Boolean, default=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

class SystemMetric(Base):
    __tablename__ = "system_metrics"

    id = Column(String, primary_key=True, default=generate_uuid)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    cpu_usage = Column(Float, nullable=False)
    cpu_cores = Column(Integer, nullable=True)
    memory_usage = Column(Float, nullable=False)
    total_memory_mb = Column(Float, nullable=True)
    disk_usage = Column(Float, nullable=False)
    total_disk_gb = Column(Float, nullable=True)
    uptime_seconds = Column(Float, nullable=True)
    bytes_sent = Column(Float, default=0.0)
    bytes_recv = Column(Float, default=0.0)
    network_interfaces = Column(JSON, default=dict)
    timestamp = Column(DateTime(timezone=True), default=utc_now, index=True)

    asset = relationship("Asset", back_populates="metrics")

class SecurityEventSeverity(str, enum.Enum):
    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(String, primary_key=True, default=generate_uuid)
    timestamp = Column(DateTime(timezone=True), default=utc_now, index=True)
    source = Column(String, nullable=False, index=True)  # e.g., "syslog", "auth.log", "wazuh", "agent", "app"
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    category = Column(String, nullable=False, index=True)  # Authentication, Integrity, Process, Network, Service
    severity = Column(SQLEnum(SecurityEventSeverity), nullable=False, default=SecurityEventSeverity.INFORMATIONAL, index=True)
    username = Column(String, nullable=True, index=True)
    description = Column(Text, nullable=False)
    raw_details = Column(JSON, default=dict)
    sanitized_details = Column(JSON, default=dict)
    is_demo = Column(Boolean, default=False)

    asset = relationship("Asset", back_populates="events")
    alerts = relationship("Alert", back_populates="trigger_event")

class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(String, primary_key=True, default=generate_uuid)
    rule_code = Column(String, unique=True, nullable=False, index=True)  # e.g., "SEC-001"
    name = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(SQLEnum(SecurityEventSeverity), nullable=False, default=SecurityEventSeverity.MEDIUM)
    is_enabled = Column(Boolean, default=True)
    category = Column(String, nullable=False)
    threshold_count = Column(Integer, default=5)
    time_window_seconds = Column(Integer, default=300)
    recommended_action = Column(Text, nullable=True)
    last_triggered_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    alerts = relationship("Alert", back_populates="rule")

class AlertStatus(str, enum.Enum):
    NEW = "New"
    ACKNOWLEDGED = "Acknowledged"
    INVESTIGATING = "Investigating"
    RESOLVED = "Resolved"
    FALSE_POSITIVE = "False Positive"

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, default=generate_uuid)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(SQLEnum(SecurityEventSeverity), nullable=False, index=True)
    status = Column(SQLEnum(AlertStatus), default=AlertStatus.NEW, nullable=False, index=True)
    source = Column(String, nullable=False)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_id = Column(String, ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True)
    trigger_event_id = Column(String, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True)
    assigned_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    recommended_action = Column(Text, nullable=True)
    cooldown_until = Column(DateTime(timezone=True), nullable=True)
    timestamp = Column(DateTime(timezone=True), default=utc_now, index=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    is_demo = Column(Boolean, default=False)

    asset = relationship("Asset", back_populates="alerts")
    rule = relationship("DetectionRule", back_populates="alerts")
    trigger_event = relationship("SecurityEvent", back_populates="alerts")
    assigned_user = relationship("User", back_populates="assigned_alerts")
    comments = relationship("AlertComment", back_populates="alert", cascade="all, delete-orphan")
    incident_links = relationship("IncidentAlert", back_populates="alert")

class AlertComment(Base):
    __tablename__ = "alert_comments"

    id = Column(String, primary_key=True, default=generate_uuid)
    alert_id = Column(String, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    author_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    comment = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    alert = relationship("Alert", back_populates="comments")

class IncidentStatus(str, enum.Enum):
    OPEN = "Open"
    INVESTIGATING = "Investigating"
    CONTAINED = "Contained"
    RESOLVED = "Resolved"
    CLOSED = "Closed"

class IncidentPriority(str, enum.Enum):
    P1_CRITICAL = "P1 Critical"
    P2_HIGH = "P2 High"
    P3_MEDIUM = "P3 Medium"
    P4_LOW = "P4 Low"

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String, primary_key=True, default=generate_uuid)
    incident_number = Column(String, unique=True, nullable=False, index=True)  # e.g., INC-2026-001
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    status = Column(SQLEnum(IncidentStatus), default=IncidentStatus.OPEN, nullable=False, index=True)
    priority = Column(SQLEnum(IncidentPriority), default=IncidentPriority.P3_MEDIUM, nullable=False, index=True)
    assigned_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    remediation_notes = Column(Text, nullable=True)
    root_cause = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, index=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    is_demo = Column(Boolean, default=False)

    assigned_user = relationship("User", back_populates="assigned_incidents")
    alerts = relationship("IncidentAlert", back_populates="incident", cascade="all, delete-orphan")
    assets = relationship("IncidentAsset", back_populates="incident", cascade="all, delete-orphan")
    comments = relationship("IncidentComment", back_populates="incident", cascade="all, delete-orphan")
    history = relationship("IncidentHistory", back_populates="incident", cascade="all, delete-orphan")

class IncidentAlert(Base):
    __tablename__ = "incident_alerts"

    incident_id = Column(String, ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    alert_id = Column(String, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    incident = relationship("Incident", back_populates="alerts")
    alert = relationship("Alert", back_populates="incident_links")

class IncidentAsset(Base):
    __tablename__ = "incident_assets"

    incident_id = Column(String, ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    incident = relationship("Incident", back_populates="assets")
    asset = relationship("Asset", back_populates="incidents")

class IncidentComment(Base):
    __tablename__ = "incident_comments"

    id = Column(String, primary_key=True, default=generate_uuid)
    incident_id = Column(String, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    author_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    comment = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    incident = relationship("Incident", back_populates="comments")

class IncidentHistory(Base):
    __tablename__ = "incident_history"

    id = Column(String, primary_key=True, default=generate_uuid)
    incident_id = Column(String, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String, nullable=False)  # e.g., "Status Changed", "Assigned Analyst", "Added Note"
    old_value = Column(String, nullable=True)
    new_value = Column(String, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=utc_now)

    incident = relationship("Incident", back_populates="history")

# File Integrity Monitoring (FIM)
class FileIntegrityBaseline(Base):
    __tablename__ = "file_integrity_baselines"

    id = Column(String, primary_key=True, default=generate_uuid)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    file_path = Column(String, nullable=False)
    sha256_hash = Column(String, nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    permissions = Column(String, nullable=True)
    owner = Column(String, nullable=True)
    is_approved = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

class FileIntegrityEvent(Base):
    __tablename__ = "file_integrity_events"

    id = Column(String, primary_key=True, default=generate_uuid)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    file_path = Column(String, nullable=False)
    change_type = Column(String, nullable=False)  # Modified, Created, Deleted, PermissionChanged
    old_hash = Column(String, nullable=True)
    new_hash = Column(String, nullable=True)
    detected_at = Column(DateTime(timezone=True), default=utc_now)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    username = Column(String, nullable=True)
    action = Column(String, nullable=False, index=True)  # e.g., "USER_LOGIN", "ASSET_DELETE", "ALERT_ACK"
    category = Column(String, nullable=False, index=True)  # Auth, Assets, Incidents, Settings
    details = Column(JSON, default=dict)
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=utc_now, index=True)

class Integration(Base):
    __tablename__ = "integrations"

    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, unique=True, nullable=False)  # Prometheus, Grafana, Wazuh, SMTP
    type = Column(String, nullable=False)  # monitoring, siem, notification
    is_enabled = Column(Boolean, default=False)
    is_connected = Column(Boolean, default=False)
    config = Column(JSON, default=dict)
    last_sync = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

class PlatformSettings(Base):
    __tablename__ = "platform_settings"

    key = Column(String, primary_key=True)
    value = Column(JSON, nullable=False)
    description = Column(String, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
