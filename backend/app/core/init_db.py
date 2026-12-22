import logging
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import settings
from app.core.security import get_password_hash
from app.models import (
    User, Role, Permission, SystemRole, DetectionRule,
    SecurityEventSeverity, PlatformSettings
)

logger = logging.getLogger(__name__)

# Standard Permissions Mapping
STANDARD_PERMISSIONS = [
    # Asset Management
    ("assets:read", "View Assets", "Assets", "Can view all monitored assets"),
    ("assets:write", "Manage Assets", "Assets", "Can create and modify assets"),
    ("assets:delete", "Delete Assets", "Assets", "Can delete assets"),

    # Server & Network Monitoring
    ("metrics:read", "View Telemetry", "Monitoring", "Can view real-time and historical metrics"),

    # Security Events
    ("events:read", "View Security Events", "Events", "Can inspect security events"),
    ("events:write", "Ingest Events", "Events", "Can push security events"),

    # Alerts
    ("alerts:read", "View Alerts", "Alerts", "Can view generated alerts"),
    ("alerts:manage", "Manage Alerts", "Alerts", "Can acknowledge and resolve alerts"),

    # Incidents
    ("incidents:read", "View Incidents", "Incidents", "Can view incidents"),
    ("incidents:manage", "Manage Incidents", "Incidents", "Can create, update, and resolve incidents"),

    # Detection Rules
    ("rules:manage", "Manage Detection Rules", "Detection", "Can configure and tune detection rules"),

    # File Integrity
    ("fim:read", "View File Integrity", "Integrity", "Can view integrity baselines and events"),
    ("fim:manage", "Manage File Integrity", "Integrity", "Can approve file baselines"),

    # Administration
    ("users:manage", "Manage Users", "Admin", "Can create users and assign roles"),
    ("integrations:manage", "Manage Integrations", "Admin", "Can configure external integrations"),
    ("settings:manage", "Manage Settings", "Admin", "Can change platform settings"),
    ("audit:read", "View Audit Logs", "Admin", "Can view audit trail"),
]

# Baseline Detection Rules
DEFAULT_DETECTION_RULES = [
    (
        "SEC-001",
        "Repeated Failed Authentication",
        "Triggers when multiple failed login attempts are observed within a short time window.",
        SecurityEventSeverity.HIGH,
        "Authentication",
        5,
        300,
        "Investigate source IP, verify account lock status, and check for credential stuffing."
    ),
    (
        "SEC-002",
        "Successful Login Following Failures",
        "Triggers when a successful login occurs immediately following multiple failed attempts on the same account.",
        SecurityEventSeverity.CRITICAL,
        "Authentication",
        1,
        180,
        "Confirm user identity, verify session token and IP geolocation, rotate credentials if unauthorized."
    ),
    (
        "SEC-003",
        "Unexpected Administrator Account Creation",
        "Triggers when a new account with elevated administrator privileges is created.",
        SecurityEventSeverity.CRITICAL,
        "Privilege",
        1,
        60,
        "Verify administrative approval for new privilege delegation, check authorized change requests."
    ),
    (
        "SEC-004",
        "Monitored File Integrity Hash Change",
        "Triggers when an approved file baseline hash modification is detected.",
        SecurityEventSeverity.HIGH,
        "Integrity",
        1,
        60,
        "Inspect modified binary or config file diff, compare with repository package release hash."
    ),
    (
        "SEC-005",
        "Excessive CPU Consumption (>85%)",
        "Triggers when host CPU usage exceeds the critical threshold continuously.",
        SecurityEventSeverity.MEDIUM,
        "Performance",
        3,
        300,
        "Inspect top process consumers via agent telemetry, analyze potential runaway tasks or cryptominers."
    ),
    (
        "SEC-006",
        "Missing Agent Heartbeat",
        "Triggers when an enrolled agent ceases telemetry reporting past the threshold.",
        SecurityEventSeverity.HIGH,
        "Availability",
        1,
        60,
        "Check network reachability, host uptime, and systemd service status on target machine."
    ),
    (
        "SEC-007",
        "Critical Disk Space Utilization (>90%)",
        "Triggers when monitored storage volume exceeds safe operational limits.",
        SecurityEventSeverity.HIGH,
        "Infrastructure",
        1,
        120,
        "Purge rotated logs, inspect core dumps, expand volume storage if necessary."
    ),
    (
        "SEC-008",
        "Unusual Increase in Event Volume",
        "Triggers when security event ingestion rate spikes significantly above historical baseline.",
        SecurityEventSeverity.MEDIUM,
        "Anomaly",
        50,
        120,
        "Examine event source distribution to identify flood source, check for operational anomalies or scanning."
    ),
]

async def init_db_data(db: AsyncSession):
    """Seed foundational permissions, roles, baseline rules, and administrator."""
    # 1. Seed Permissions
    permissions_dict = {}
    for code, name, category, desc in STANDARD_PERMISSIONS:
        result = await db.execute(select(Permission).where(Permission.code == code))
        perm = result.scalar_one_or_none()
        if not perm:
            perm = Permission(code=code, name=name, category=category, description=desc)
            db.add(perm)
            await db.flush()
        permissions_dict[code] = perm

    # 2. Seed Roles
    # Administrator (Full Permissions)
    result = await db.execute(select(Role).where(Role.name == SystemRole.ADMINISTRATOR))
    admin_role = result.scalar_one_or_none()
    if not admin_role:
        admin_role = Role(
            name=SystemRole.ADMINISTRATOR,
            description="Full platform administration and configuration.",
            is_default=False
        )
        admin_role.permissions = list(permissions_dict.values())
        db.add(admin_role)

    # SOC Analyst
    result = await db.execute(select(Role).where(Role.name == SystemRole.SOC_ANALYST))
    soc_role = result.scalar_one_or_none()
    if not soc_role:
        soc_role = Role(
            name=SystemRole.SOC_ANALYST,
            description="View events, analyze alerts, investigate incidents and generate reports.",
            is_default=False
        )
        soc_perms = [
            p for code, p in permissions_dict.items()
            if not code.startswith("users:") and not code.startswith("settings:") and not code.startswith("integrations:")
        ]
        soc_role.permissions = soc_perms
        db.add(soc_role)

    # IT Technician
    result = await db.execute(select(Role).where(Role.name == SystemRole.IT_TECHNICIAN))
    tech_role = result.scalar_one_or_none()
    if not tech_role:
        tech_role = Role(
            name=SystemRole.IT_TECHNICIAN,
            description="View infrastructure, manage assets, and monitor system performance.",
            is_default=False
        )
        tech_perms = [
            permissions_dict.get("assets:read"),
            permissions_dict.get("assets:write"),
            permissions_dict.get("metrics:read"),
            permissions_dict.get("alerts:read"),
            permissions_dict.get("incidents:read"),
            permissions_dict.get("fim:read"),
        ]
        tech_role.permissions = [p for p in tech_perms if p]
        db.add(tech_role)

    # Viewer
    result = await db.execute(select(Role).where(Role.name == SystemRole.VIEWER))
    viewer_role = result.scalar_one_or_none()
    if not viewer_role:
        viewer_role = Role(
            name=SystemRole.VIEWER,
            description="Read-only access to permitted dashboards, analytics, and reports.",
            is_default=True
        )
        viewer_perms = [
            permissions_dict.get("assets:read"),
            permissions_dict.get("metrics:read"),
            permissions_dict.get("events:read"),
            permissions_dict.get("alerts:read"),
            permissions_dict.get("incidents:read"),
            permissions_dict.get("fim:read"),
        ]
        viewer_role.permissions = [p for p in viewer_perms if p]
        db.add(viewer_role)

    await db.flush()

    # 3. Seed Initial Administrator Account
    result = await db.execute(select(User).where(User.username == settings.INITIAL_ADMIN_USERNAME))
    admin_user = result.scalar_one_or_none()
    if not admin_user:
        hashed_pw = get_password_hash(settings.INITIAL_ADMIN_PASSWORD)
        admin_user = User(
            username=settings.INITIAL_ADMIN_USERNAME,
            email=settings.INITIAL_ADMIN_EMAIL,
            hashed_password=hashed_pw,
            full_name=settings.INITIAL_ADMIN_FULLNAME,
            is_active=True,
            is_superuser=True
        )
        admin_user.roles = [admin_role]
        db.add(admin_user)
        logger.info(f"Initialized administrative account: {settings.INITIAL_ADMIN_USERNAME}")

    # 4. Seed Baseline Detection Rules
    for code, name, desc, sev, cat, thresh, win, rec in DEFAULT_DETECTION_RULES:
        result = await db.execute(select(DetectionRule).where(DetectionRule.rule_code == code))
        rule = result.scalar_one_or_none()
        if not rule:
            rule = DetectionRule(
                rule_code=code,
                name=name,
                description=desc,
                severity=sev,
                category=cat,
                threshold_count=thresh,
                time_window_seconds=win,
                recommended_action=rec,
                is_enabled=True
            )
            db.add(rule)

    await db.commit()
    logger.info("Foundational security and system rules seeded successfully.")
