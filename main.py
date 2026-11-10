from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Optional
import psycopg
import json 
import os

def get_connection():
    return psycopg.connect(
        host="localhost",
        port=5432,
        dbname="aepttassheild_dlp",
        user="postgres",
        password="12345678"
    )
app = FastAPI(title="AepttasShield Policy Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class Policy(BaseModel):
    rule_id: str
    policy_name: str
    data_class: str
    channel: str
    severity: str
    priority: int
    action: str
    status: str = "ACTIVE"
    description: str = ""

class PolicyException(BaseModel):
    rule_id: str
    exception_type: str
    exception_value: str
    description: str = ""

class PolicyVersionCreate(BaseModel):
    policy_definition: dict
    created_by: str

class PolicyValidation(BaseModel):
    rule_id: str
    data_class: str
    channel: str
    severity: str
    priority: int
    action: str

class UserRole(BaseModel):
    username: str
    role: str

# ── Compliance Module Models ─────────────────────────────────────────────────

class ComplianceFramework(BaseModel):
    name: str
    version: str = ""
    description: str = ""
    status: str = "ACTIVE"

class ComplianceControl(BaseModel):
    framework_id: int
    policy_id: Optional[int] = None
    control_code: str
    control_name: str
    description: str = ""
    category: str = ""
    status: str = "ACTIVE"
    owner: str = ""

class ComplianceAssessment(BaseModel):
    control_id: int
    assessed_by: str
    result: str
    score: Optional[float] = None
    notes: str = ""
    next_review_date: Optional[str] = None

class ComplianceEvidence(BaseModel):
    assessment_id: Optional[int] = None
    audit_log_id: Optional[int] = None
    evidence_type: str = "MANUAL"
    title: Optional[str] = None
    message: Optional[str] = None
    description: str = ""
    collected_by: str = ""

class ComplianceAuditHistory(BaseModel):
    actor: str
    action: str
    target_type: str = ""
    target_id: Optional[int] = None
    description: str = ""

# ─────────────────────────────────────────────────────────────────────────────

@app.post("/check-role")
def check_role(user: UserRole):

    allowed_roles = ["ADMIN", "POLICY_MANAGER", "VIEWER"]

    if user.role.upper() not in allowed_roles:
        return {
            "authorized": False,
            "message": "Invalid role"
        }

    if user.role.upper() == "VIEWER":
        return {
            "authorized": False,
            "message": "Viewer cannot approve or deploy policies"
        }

    return {
        "authorized": True,
        "username": user.username,
        "role": user.role.upper(),
        "message": "User is authorized"
    }

@app.post("/validate-policy")
def validate_policy(policy: PolicyValidation):

    errors = []

    if not policy.rule_id.strip():
        errors.append("Rule ID is required")

    if policy.data_class not in ["Public", "Internal", "Confidential", "Restricted"]:
        errors.append("Invalid data class")

    if policy.channel not in ["WEB", "EMAIL", "USB", "CLOUD"]:
        errors.append("Invalid channel")

    if policy.severity not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        errors.append("Invalid severity")

    if policy.action not in ["ALLOW", "WARN", "BLOCK"]:
        errors.append("Invalid action")

    if policy.priority < 1:
        errors.append("Priority must be greater than 0")

    if errors:
        return {
            "valid": False,
            "errors": errors
        }

    return {
        "valid": True,
        "message": "Policy schema validation successful"
    }


@app.post("/policies/{rule_id}/versions/{version_number}/approve")
def approve_policy_version(
    rule_id: str,
    version_number: int,
    role: str
):
    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can approve policies"
        }

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            v.version_id,
            v.policy_id
        FROM policy_versions v
        JOIN policies p
            ON v.policy_id = p.policy_id
        WHERE p.rule_id = %s
          AND v.version_number = %s;
    """, (rule_id, version_number))

    version = cursor.fetchone()

    if version is None:
        cursor.close()
        conn.close()
        return {
            "authorized": False,
            "message": "Version not found"
        }

    version_id = version[0]
    policy_id = version[1]

    cursor.execute("""
        UPDATE policy_versions
        SET
            status = 'APPROVED',
            approved_by = %s,
            approved_at = CURRENT_TIMESTAMP
        WHERE version_id = %s;
    """, (role.upper(), version_id))

    cursor.execute("""
        INSERT INTO policy_audit_log (
            policy_id,
            version_id,
            actor,
            rule_id,
            outcome,
            explanation
        )
        VALUES (%s, %s, %s, %s, %s, %s);
    """, (
        policy_id,
        version_id,
        role.upper(),
        rule_id,
        'APPROVED',
        f'Policy version {version_number} approved by {role.upper()}.'
    ))

    conn.commit()

    cursor.close()
    conn.close()

    return {
        "authorized": True,
        "message": "Policy version approved successfully",
        "rule_id": rule_id,
        "version_number": version_number,
        "approved_by": role.upper()
    }

@app.post("/policies/{rule_id}/exceptions")
def create_exception(rule_id: str, exception: PolicyException):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT policy_id
        FROM policies
        WHERE rule_id = %s;
    """, (rule_id,))

    policy = cursor.fetchone()

    if policy is None:
        cursor.close()
        conn.close()
        return {"message": "Policy not found"}

    cursor.execute("""
        INSERT INTO policy_exceptions (
            policy_id,
            exception_type,
            exception_value,
            description
        )
        VALUES (%s, %s, %s, %s)
        RETURNING exception_id;
    """, (
        policy[0],
        exception.exception_type,
        exception.exception_value,
        exception.description
    ))

    exception_id = cursor.fetchone()[0]

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Exception created successfully",
        "exception_id": exception_id,
        "rule_id": rule_id
    }

@app.get("/policies/{rule_id}/exceptions")
def get_exceptions(rule_id: str):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            e.exception_id,
            p.rule_id,
            e.exception_type,
            e.exception_value,
            e.description
        FROM policy_exceptions e
        JOIN policies p
            ON e.policy_id = p.policy_id
        WHERE p.rule_id = %s
        ORDER BY e.exception_id;
    """, (rule_id,))

    rows = cursor.fetchall()

    cursor.close()
    conn.close()

    exceptions = []

    for row in rows:
        exceptions.append({
            "exception_id": row[0],
            "rule_id": row[1],
            "exception_type": row[2],
            "exception_value": row[3],
            "description": row[4]
        })

    return {"exceptions": exceptions}

@app.delete("/policies/{rule_id}/exceptions/{exception_id}")
def delete_exception(rule_id: str, exception_id: int):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM policy_exceptions e
        USING policies p
        WHERE e.policy_id = p.policy_id
          AND p.rule_id = %s
          AND e.exception_id = %s
        RETURNING e.exception_id;
    """, (rule_id, exception_id))

    result = cursor.fetchone()

    if result is None:
        cursor.close()
        conn.close()
        return {"message": "Exception not found"}

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Exception deleted successfully",
        "rule_id": rule_id,
        "exception_id": exception_id
    }

@app.get("/")
def root():
    return {
        "message": "AepttasShield Policy Engine is running",
        "documentation": "/docs",
        "app_ui": "/app"
    }

@app.get("/app")
def serve_app():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    frontend_file = os.path.join(base_dir, "frontend", "home.html")

    if os.path.isfile(frontend_file):
        return FileResponse(frontend_file)

    return {"message": "Frontend home.html not found"}

@app.get("/db-test")
def db_test():
    conn = get_connection()
    conn.close()
    return {"message": "Database connection successful"}


@app.get("/policies")
def get_policies():

    conn = get_connection()

    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            rule_id,
            policy_name,
            data_class,
            channel,
            severity,
            priority,
            action,
            status,
            description
        FROM policies
        ORDER BY priority ASC;
    """)

    rows = cursor.fetchall()

    cursor.close()
    conn.close()

    policies = []

    for row in rows:
        policies.append({
            "rule_id": row[0],
            "policy_name": row[1],
            "data_class": row[2],
            "channel": row[3],
            "severity": row[4],
            "priority": row[5],
            "action": row[6],
            "status": row[7],
            "description": row[8]
        })

    return {"policies": policies}
@app.post("/policies")
def create_policy(policy: Policy):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO policies (
            rule_id,
            policy_name,
            data_class,
            channel,
            severity,
            priority,
            action,
            status,
            description
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING policy_id;
    """, (
        policy.rule_id,
        policy.policy_name,
        policy.data_class,
        policy.channel,
        policy.severity,
        policy.priority,
        policy.action,
        policy.status,
        policy.description
    ))

    policy_id = cursor.fetchone()[0]

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Policy created successfully",
        "policy_id": policy_id,
        "rule_id": policy.rule_id
    }
@app.put("/policies/{rule_id}")
def update_policy(rule_id: str, policy: Policy):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE policies
        SET
            policy_name = %s,
            data_class = %s,
            channel = %s,
            severity = %s,
            priority = %s,
            action = %s,
            status = %s,
            description = %s,
            updated_at = CURRENT_TIMESTAMP
        WHERE rule_id = %s
        RETURNING policy_id;
    """, (
        policy.policy_name,
        policy.data_class,
        policy.channel,
        policy.severity,
        policy.priority,
        policy.action,
        policy.status,
        policy.description,
        rule_id
    ))

    result = cursor.fetchone()

    if result is None:
        cursor.close()
        conn.close()
        return {"message": "Policy not found"}

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Policy updated successfully",
        "rule_id": rule_id
    }
@app.delete("/policies/{rule_id}")
def delete_policy(rule_id: str):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM policies
        WHERE rule_id = %s
        RETURNING policy_id;
    """, (rule_id,))

    result = cursor.fetchone()

    if result is None:
        cursor.close()
        conn.close()
        return {"message": "Policy not found"}

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Policy deleted successfully",
        "rule_id": rule_id
    }
@app.get("/policies/{rule_id}/versions")
def get_policy_versions(rule_id: str):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            v.version_id,
            p.rule_id,
            v.version_number,
            v.policy_definition,
            v.status,
            v.created_by,
            v.created_at
        FROM policy_versions v
        JOIN policies p
            ON v.policy_id = p.policy_id
        WHERE p.rule_id = %s
        ORDER BY v.version_number;
    """, (rule_id,))

    rows = cursor.fetchall()

    cursor.close()
    conn.close()

    versions = []

    for row in rows:
        versions.append({
            "version_id": row[0],
            "rule_id": row[1],
            "version_number": row[2],
            "policy_definition": row[3],
            "status": row[4],
            "created_by": row[5],
            "created_at": row[6]
        })

    return {"versions": versions}

@app.post("/policies/{rule_id}/versions")
def create_policy_version(
    rule_id: str,
    version: PolicyVersionCreate
):
    conn = get_connection()
    cursor = conn.cursor()

    # Find policy
    cursor.execute("""
        SELECT policy_id
        FROM policies
        WHERE rule_id = %s;
    """, (rule_id,))

    policy = cursor.fetchone()

    if policy is None:
        cursor.close()
        conn.close()
        return {"message": "Policy not found"}

    policy_id = policy[0]

    # Find latest version number
    cursor.execute("""
        SELECT COALESCE(MAX(version_number), 0)
        FROM policy_versions
        WHERE policy_id = %s;
    """, (policy_id,))

    latest_version = cursor.fetchone()[0]
    new_version = latest_version + 1

    # Create new version
    cursor.execute("""
        INSERT INTO policy_versions (
            policy_id,
            version_number,
            policy_definition,
            status,
            created_by
        )
        VALUES (%s, %s, %s, 'DRAFT', %s)
        RETURNING version_id;
    """, (
        policy_id,
        new_version,
        json.dumps(version.policy_definition),
        version.created_by
    ))

    version_id = cursor.fetchone()[0]

    # Audit log
    cursor.execute("""
        INSERT INTO policy_audit_log (
            policy_id,
            version_id,
            actor,
            rule_id,
            outcome,
            explanation
        )
        VALUES (%s, %s, %s, %s, %s, %s);
    """, (
        policy_id,
        version_id,
        version.created_by,
        rule_id,
        "VERSION_CREATED",
        f"Policy version {new_version} created."
    ))

    conn.commit()

    cursor.close()
    conn.close()

    return {
        "message": "Policy version created successfully",
        "rule_id": rule_id,
        "version_id": version_id,
        "version_number": new_version,
        "status": "DRAFT",
        "created_by": version.created_by
    }

@app.post("/policies/{rule_id}/rollback/{version_number}")
def rollback_policy(rule_id: str, version_number: int):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            v.policy_id,
            v.version_id,
            v.policy_definition
        FROM policy_versions v
        JOIN policies p
            ON v.policy_id = p.policy_id
        WHERE p.rule_id = %s
          AND v.version_number = %s;
    """, (rule_id, version_number))

    version = cursor.fetchone()

    if version is None:
        cursor.close()
        conn.close()
        return {"message": "Version not found"}

    policy_id = version[0]
    version_id = version[1]
    policy_definition = version[2]

    cursor.execute("""
        UPDATE policies
        SET
            data_class = %s,
            channel = %s,
            severity = %s,
            priority = %s,
            action = %s,
            updated_at = CURRENT_TIMESTAMP
        WHERE policy_id = %s;
    """, (
        policy_definition["data_class"],
        policy_definition["channel"],
        policy_definition["severity"],
        policy_definition["priority"],
        policy_definition["action"],
        policy_id
    ))

    cursor.execute("""
        INSERT INTO policy_audit_log (
            policy_id,
            version_id,
            actor,
            rule_id,
            outcome,
            explanation
        )
        VALUES (%s, %s, %s, %s, %s, %s);
    """, (
        policy_id,
        version_id,
        "API",
        rule_id,
        "ROLLBACK",
        f"Policy rolled back to version {version_number}."
    ))

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Policy rolled back successfully",
        "rule_id": rule_id,
        "version_number": version_number
    }
@app.get("/audit-logs")
def get_audit_logs():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            audit_id,
            policy_id,
            version_id,
            actor,
            device_id,
            event_timestamp,
            rule_id,
            outcome,
            channel,
            data_class,
            destination,
            risk_score,
            explanation
        FROM policy_audit_log
        ORDER BY event_timestamp DESC;
    """)

    rows = cursor.fetchall()

    cursor.close()
    conn.close()

    logs = []

    for row in rows:
        logs.append({
            "audit_id": row[0],
            "policy_id": row[1],
            "version_id": row[2],
            "actor": row[3],
            "device_id": row[4],
            "event_timestamp": row[5],
            "rule_id": row[6],
            "outcome": row[7],
            "channel": row[8],
            "data_class": row[9],
            "destination": row[10],
            "risk_score": row[11],
            "explanation": row[12]
        })

    return {"audit_logs": logs}

@app.post("/evaluate")
def evaluate_policy(
    data_class: str,
    channel: str,
    destination: str
):
    conn = get_connection()
    cursor = conn.cursor()

    # Check for exception first
    cursor.execute("""
        SELECT
            p.policy_id,
            p.rule_id,
            p.policy_name
        FROM policies p
        JOIN policy_exceptions e
            ON p.policy_id = e.policy_id
        WHERE p.status = 'ACTIVE'
          AND p.data_class = %s
          AND p.channel = %s
          AND e.exception_type = 'DESTINATION'
          AND e.exception_value = %s
        LIMIT 1;
    """, (data_class, channel, destination))

    exception = cursor.fetchone()

    if exception:
        cursor.execute("""
            INSERT INTO policy_audit_log (
                policy_id,
                actor,
                rule_id,
                outcome,
                channel,
                data_class,
                destination,
                explanation
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
        """, (
            exception[0],
            'API',
            exception[1],
            'ALLOW',
            channel,
            data_class,
            destination,
            'Policy exception matched. Activity is allowed.'
        ))

        conn.commit()
        cursor.close()
        conn.close()

        return {
            "decision": "ALLOW",
            "rule_id": exception[1],
            "policy_name": exception[2],
            "reason": "Policy exception matched. Activity is allowed."
        }

    # Normal policy evaluation
    cursor.execute("""
        SELECT
            p.policy_id,
            p.rule_id,
            p.policy_name,
            p.severity,
            p.priority,
            p.action
        FROM policies p
        JOIN policy_conditions c
            ON p.policy_id = c.policy_id
        WHERE p.status = 'ACTIVE'
          AND LOWER(p.data_class) = LOWER(%s)
          AND LOWER(p.channel) = LOWER(%s)
          AND LOWER(c.destination) = %s
        ORDER BY p.priority ASC
        LIMIT 1;
""", (
    data_class,
    channel,
    (
        "external"
        if "." in destination.strip()
        else destination.strip().lower()
    )
))
    row = cursor.fetchone()

    if row:
        cursor.execute("""
            INSERT INTO policy_audit_log (
                policy_id,
                actor,
                rule_id,
                outcome,
                channel,
                data_class,
                destination,
                explanation
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
        """, (
            row[0],
            'API',
            row[1],
            row[5],
            channel,
            data_class,
            destination,
            f'Policy {row[1]} matched the activity.'
        ))

        conn.commit()
        cursor.close()
        conn.close()

        return {
            "decision": row[5],
            "rule_id": row[1],
            "policy_name": row[2],
            "severity": row[3],
            "priority": row[4],
            "reason": f"Policy {row[1]} matched the activity."
        }

    cursor.execute("""
        INSERT INTO policy_audit_log (
            actor,
            outcome,
            channel,
            data_class,
            destination,
            explanation
        )
        VALUES (%s, %s, %s, %s, %s, %s);
    """, (
        "API",
        "ALLOW",
        channel,
        data_class,
        destination,
        "No matching policy found. Activity is allowed."
    ))

    conn.commit()

    cursor.close()
    conn.close()

    return {
        "decision": "ALLOW",
        "reason": "No matching policy found."
    }

@app.post("/simulate")
def simulate_policy(
    data_class: str,
    channel: str,
    destination: str
):
    conn = get_connection()
    cursor = conn.cursor()

    destination_value = destination.strip().lower()

    # Map the supplied destination to its policy category.
    if destination_value == "external" or "." in destination_value:
        destination_category = "external"
    elif destination_value == "untrusted":
        destination_category = "untrusted"
    else:
        destination_category = destination_value

    cursor.execute("""
        SELECT
            p.rule_id,
            p.policy_name,
            p.severity,
            p.priority,
            p.action
        FROM policies p
        JOIN policy_conditions c
            ON p.policy_id = c.policy_id
        WHERE p.status = 'ACTIVE'
          AND LOWER(p.data_class) = LOWER(%s)
          AND LOWER(p.channel) = LOWER(%s)
          AND LOWER(c.destination) = %s
        ORDER BY p.priority ASC
        LIMIT 1;
    """, (data_class, channel, destination_category))

    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if row:
        return {
            "simulation": True,
            "would_decision": row[4].upper(),
            "rule_id": row[0],
            "policy_name": row[1],
            "severity": row[2],
            "priority": row[3],
            "message": "Simulation only. No enforcement action was performed."
        }

    return {
        "simulation": True,
        "would_decision": "ALLOW",
        "message": "No matching policy found. No enforcement action was performed."
    }

@app.post("/test-policy")
def test_policy(
    data_class: str,
    channel: str,
    destination: str,
    expected_decision: str
):
    conn = get_connection()
    cursor = conn.cursor()

    destination_value = destination.strip().lower()

    # Map a domain to the External destination category.
    if (
        destination_value == "external"
        or "." in destination_value
    ):
        destination_category = "external"
    elif destination_value == "untrusted":
        destination_category = "untrusted"
    else:
        destination_category = destination_value

    cursor.execute("""
        SELECT
            p.rule_id,
            p.action
        FROM policies p
        JOIN policy_conditions c
            ON p.policy_id = c.policy_id
        WHERE p.status = 'ACTIVE'
          AND LOWER(p.data_class) = LOWER(%s)
          AND LOWER(p.channel) = LOWER(%s)
          AND LOWER(c.destination) = %s
        ORDER BY p.priority ASC
        LIMIT 1;
    """, (data_class, channel, destination_category))

    row = cursor.fetchone()

    cursor.close()
    conn.close()

    actual_decision = (
        row[1].upper() if row else "ALLOW"
    )
    expected = expected_decision.strip().upper()

    return {
        "test_result": "PASS" if actual_decision == expected else "FAIL",
        "expected_decision": expected,
        "actual_decision": actual_decision,
        "rule_id": row[0] if row else None
    }


# =============================================================================
# COMPLIANCE MODULE — Stage 3: Framework & Control Routes
# =============================================================================
#
# Every mutating route (POST / PUT / DELETE) writes a row to
# compliance_audit_history so that all Compliance actions are traceable.
#
# Authentication reuses the same role-string pattern as the Policy Engine:
#   role: str query parameter, checked against ["ADMIN", "POLICY_MANAGER"].
#
# False-positive alignment: GET /compliance/controls returns the linked DLP
# policy fields (rule_id, severity, priority, action, status) so that later
# stages can cross-reference policy enforcement data against compliance
# assessments to identify unnecessary or misconfigured alerts.
#
# Helper — write one row to compliance_audit_history
# -----------------------------------------------------------------------------

def _log_compliance_action(cursor, actor: str, action: str,
                            target_type: str, target_id, description: str):
    cursor.execute("""
        INSERT INTO compliance_audit_history (
            actor,
            action,
            target_type,
            target_id,
            description
        )
        VALUES (%s, %s, %s, %s, %s);
    """, (actor, action, target_type, target_id, description))


# =============================================================================
# FRAMEWORKS
# =============================================================================

# 1. GET /compliance/frameworks
# Returns all frameworks with the count of controls in each framework.
# -----------------------------------------------------------------------------

@app.get("/compliance/frameworks")
def get_compliance_frameworks():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            f.framework_id,
            f.name,
            f.version,
            f.description,
            f.status,
            f.created_at,
            COUNT(c.control_id) AS control_count
        FROM compliance_frameworks f
        LEFT JOIN compliance_controls c
            ON f.framework_id = c.framework_id
        GROUP BY
            f.framework_id,
            f.name,
            f.version,
            f.description,
            f.status,
            f.created_at
        ORDER BY f.framework_id ASC;
    """)

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    frameworks = []
    for row in rows:
        frameworks.append({
            "framework_id":  row[0],
            "name":          row[1],
            "version":       row[2],
            "description":   row[3],
            "status":        row[4],
            "created_at":    row[5],
            "control_count": row[6]
        })

    return {"frameworks": frameworks}


# 2. POST /compliance/frameworks
# Creates a new compliance framework.
# Validates required fields and records creation in compliance_audit_history.
# Role: ADMIN or POLICY_MANAGER only.
# -----------------------------------------------------------------------------

@app.post("/compliance/frameworks")
def create_compliance_framework(framework: ComplianceFramework, role: str = "VIEWER"):

    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can create compliance frameworks"
        }

    if not framework.name.strip():
        return {"message": "Framework name is required"}

    if framework.status.upper() not in ["ACTIVE", "ARCHIVED"]:
        return {"message": "Status must be ACTIVE or ARCHIVED"}

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO compliance_frameworks (
            name,
            version,
            description,
            status
        )
        VALUES (%s, %s, %s, %s)
        RETURNING framework_id;
    """, (
        framework.name.strip(),
        framework.version,
        framework.description,
        framework.status.upper()
    ))

    framework_id = cursor.fetchone()[0]

    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="CREATED_FRAMEWORK",
        target_type="framework",
        target_id=framework_id,
        description=f"Framework '{framework.name}' created."
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance framework created successfully",
        "framework_id": framework_id,
        "name": framework.name,
        "status": framework.status.upper()
    }


# 3. PUT /compliance/frameworks/{framework_id}
# Updates an existing compliance framework.
# Records the change in compliance_audit_history.
# Role: ADMIN or POLICY_MANAGER only.
# -----------------------------------------------------------------------------

@app.put("/compliance/frameworks/{framework_id}")
def update_compliance_framework(
    framework_id: int,
    framework: ComplianceFramework,
    role: str = "VIEWER"
):
    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can update compliance frameworks"
        }

    if not framework.name.strip():
        return {"message": "Framework name is required"}

    if framework.status.upper() not in ["ACTIVE", "ARCHIVED"]:
        return {"message": "Status must be ACTIVE or ARCHIVED"}

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE compliance_frameworks
        SET
            name        = %s,
            version     = %s,
            description = %s,
            status      = %s
        WHERE framework_id = %s
        RETURNING framework_id;
    """, (
        framework.name.strip(),
        framework.version,
        framework.description,
        framework.status.upper(),
        framework_id
    ))

    result = cursor.fetchone()

    if result is None:
        cursor.close()
        conn.close()
        return {"message": "Framework not found"}

    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="UPDATED_FRAMEWORK",
        target_type="framework",
        target_id=framework_id,
        description=f"Framework '{framework.name}' updated."
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance framework updated successfully",
        "framework_id": framework_id,
        "name": framework.name,
        "status": framework.status.upper()
    }


# 4. DELETE /compliance/frameworks/{framework_id}
# Deletes a compliance framework.
# Related controls are removed automatically by ON DELETE CASCADE (DB schema).
# Records the action in compliance_audit_history before deletion.
# Role: ADMIN only (destructive action).
# -----------------------------------------------------------------------------

@app.delete("/compliance/frameworks/{framework_id}")
def delete_compliance_framework(framework_id: int, role: str = "VIEWER"):

    if role.upper() != "ADMIN":
        return {
            "authorized": False,
            "message": "Only ADMIN can delete compliance frameworks"
        }

    conn = get_connection()
    cursor = conn.cursor()

    # Fetch name for the audit log before deleting
    cursor.execute("""
        SELECT name
        FROM compliance_frameworks
        WHERE framework_id = %s;
    """, (framework_id,))

    row = cursor.fetchone()

    if row is None:
        cursor.close()
        conn.close()
        return {"message": "Framework not found"}

    framework_name = row[0]

    # Log BEFORE delete so the FK is still intact
    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="DELETED_FRAMEWORK",
        target_type="framework",
        target_id=framework_id,
        description=f"Framework '{framework_name}' deleted (cascade removes its controls)."
    )

    # ON DELETE CASCADE in the schema removes compliance_controls automatically
    cursor.execute("""
        DELETE FROM compliance_frameworks
        WHERE framework_id = %s;
    """, (framework_id,))

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance framework deleted successfully",
        "framework_id": framework_id,
        "name": framework_name
    }


# =============================================================================
# CONTROLS
# =============================================================================

# 5. GET /compliance/controls
# Returns all controls with framework information AND linked DLP policy fields.
# The policy fields (rule_id, severity, priority, action, status) are included
# so that later false-positive analysis can compare compliance requirements
# against actual DLP enforcement data from policy_audit_log.
# -----------------------------------------------------------------------------

@app.get("/compliance/controls")
def get_compliance_controls():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            c.control_id,
            c.control_code,
            c.control_name,
            c.description,
            c.category,
            c.status,
            c.owner,
            c.created_at,
            f.framework_id,
            f.name          AS framework_name,
            f.version       AS framework_version,
            c.policy_id,
            p.rule_id,
            p.policy_name,
            p.severity,
            p.priority,
            p.action        AS policy_action,
            p.status        AS policy_status
        FROM compliance_controls c
        JOIN compliance_frameworks f
            ON c.framework_id = f.framework_id
        LEFT JOIN policies p
            ON c.policy_id = p.policy_id
        ORDER BY c.control_id ASC;
    """)

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    controls = []
    for row in rows:
        linked_policy = None
        if row[11] is not None:          # policy_id exists
            linked_policy = {
                "policy_id":    row[11],
                "rule_id":      row[12],
                "policy_name":  row[13],
                "severity":     row[14],
                "priority":     row[15],
                "action":       row[16],
                "status":       row[17]
            }

        controls.append({
            "control_id":        row[0],
            "control_code":      row[1],
            "control_name":      row[2],
            "description":       row[3],
            "category":          row[4],
            "status":            row[5],
            "owner":             row[6],
            "created_at":        row[7],
            "framework": {
                "framework_id":      row[8],
                "name":              row[9],
                "version":           row[10]
            },
            "linked_policy":     linked_policy
        })

    return {"controls": controls}


# 6. GET /compliance/controls/{control_id}
# Returns a single control with full framework and linked DLP policy details.
# -----------------------------------------------------------------------------

@app.get("/compliance/controls/{control_id}")
def get_compliance_control(control_id: int):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            c.control_id,
            c.control_code,
            c.control_name,
            c.description,
            c.category,
            c.status,
            c.owner,
            c.created_at,
            f.framework_id,
            f.name          AS framework_name,
            f.version       AS framework_version,
            f.description   AS framework_description,
            c.policy_id,
            p.rule_id,
            p.policy_name,
            p.severity,
            p.priority,
            p.action        AS policy_action,
            p.status        AS policy_status,
            p.data_class,
            p.channel
        FROM compliance_controls c
        JOIN compliance_frameworks f
            ON c.framework_id = f.framework_id
        LEFT JOIN policies p
            ON c.policy_id = p.policy_id
        WHERE c.control_id = %s;
    """, (control_id,))

    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if row is None:
        return {"message": "Control not found"}

    linked_policy = None
    if row[12] is not None:
        linked_policy = {
            "policy_id":   row[12],
            "rule_id":     row[13],
            "policy_name": row[14],
            "severity":    row[15],
            "priority":    row[16],
            "action":      row[17],
            "status":      row[18],
            "data_class":  row[19],
            "channel":     row[20]
        }

    return {
        "control_id":   row[0],
        "control_code": row[1],
        "control_name": row[2],
        "description":  row[3],
        "category":     row[4],
        "status":       row[5],
        "owner":        row[6],
        "created_at":   row[7],
        "framework": {
            "framework_id":  row[8],
            "name":          row[9],
            "version":       row[10],
            "description":   row[11]
        },
        "linked_policy": linked_policy
    }


# 7. POST /compliance/controls
# Creates a new compliance control.
# Validates that framework_id exists.
# If policy_id is supplied, validates that the policy exists.
# Records creation in compliance_audit_history.
# Role: ADMIN or POLICY_MANAGER only.
# -----------------------------------------------------------------------------

@app.post("/compliance/controls")
def create_compliance_control(control: ComplianceControl, role: str = "VIEWER"):

    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can create compliance controls"
        }

    if not control.control_code.strip():
        return {"message": "control_code is required"}

    if not control.control_name.strip():
        return {"message": "control_name is required"}

    if control.status.upper() not in ["ACTIVE", "INACTIVE"]:
        return {"message": "Status must be ACTIVE or INACTIVE"}

    conn = get_connection()
    cursor = conn.cursor()

    # Validate framework exists
    cursor.execute("""
        SELECT framework_id
        FROM compliance_frameworks
        WHERE framework_id = %s;
    """, (control.framework_id,))

    if cursor.fetchone() is None:
        cursor.close()
        conn.close()
        return {"message": f"Framework ID {control.framework_id} not found"}

    # Validate policy exists if policy_id was supplied
    if control.policy_id is not None:
        cursor.execute("""
            SELECT policy_id, rule_id
            FROM policies
            WHERE policy_id = %s;
        """, (control.policy_id,))

        if cursor.fetchone() is None:
            cursor.close()
            conn.close()
            return {"message": f"Policy ID {control.policy_id} not found"}

    cursor.execute("""
        INSERT INTO compliance_controls (
            framework_id,
            policy_id,
            control_code,
            control_name,
            description,
            category,
            status,
            owner
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING control_id;
    """, (
        control.framework_id,
        control.policy_id,
        control.control_code.strip(),
        control.control_name.strip(),
        control.description,
        control.category,
        control.status.upper(),
        control.owner
    ))

    control_id = cursor.fetchone()[0]

    policy_note = (
        f" Linked to policy_id {control.policy_id}."
        if control.policy_id is not None else ""
    )
    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="CREATED_CONTROL",
        target_type="control",
        target_id=control_id,
        description=(
            f"Control '{control.control_code}' created under framework_id "
            f"{control.framework_id}.{policy_note}"
        )
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance control created successfully",
        "control_id": control_id,
        "control_code": control.control_code,
        "framework_id": control.framework_id,
        "policy_id": control.policy_id
    }


# 8. PUT /compliance/controls/{control_id}
# Updates an existing compliance control.
# Validates framework_id and policy_id when supplied.
# Records the change in compliance_audit_history.
# Role: ADMIN or POLICY_MANAGER only.
# -----------------------------------------------------------------------------

@app.put("/compliance/controls/{control_id}")
def update_compliance_control(
    control_id: int,
    control: ComplianceControl,
    role: str = "VIEWER"
):
    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can update compliance controls"
        }

    if not control.control_code.strip():
        return {"message": "control_code is required"}

    if not control.control_name.strip():
        return {"message": "control_name is required"}

    if control.status.upper() not in ["ACTIVE", "INACTIVE"]:
        return {"message": "Status must be ACTIVE or INACTIVE"}

    conn = get_connection()
    cursor = conn.cursor()

    # Validate control exists
    cursor.execute("""
        SELECT control_id
        FROM compliance_controls
        WHERE control_id = %s;
    """, (control_id,))

    if cursor.fetchone() is None:
        cursor.close()
        conn.close()
        return {"message": "Control not found"}

    # Validate framework exists
    cursor.execute("""
        SELECT framework_id
        FROM compliance_frameworks
        WHERE framework_id = %s;
    """, (control.framework_id,))

    if cursor.fetchone() is None:
        cursor.close()
        conn.close()
        return {"message": f"Framework ID {control.framework_id} not found"}

    # Validate policy exists if policy_id was supplied
    if control.policy_id is not None:
        cursor.execute("""
            SELECT policy_id
            FROM policies
            WHERE policy_id = %s;
        """, (control.policy_id,))

        if cursor.fetchone() is None:
            cursor.close()
            conn.close()
            return {"message": f"Policy ID {control.policy_id} not found"}

    cursor.execute("""
        UPDATE compliance_controls
        SET
            framework_id = %s,
            policy_id    = %s,
            control_code = %s,
            control_name = %s,
            description  = %s,
            category     = %s,
            status       = %s,
            owner        = %s
        WHERE control_id = %s
        RETURNING control_id;
    """, (
        control.framework_id,
        control.policy_id,
        control.control_code.strip(),
        control.control_name.strip(),
        control.description,
        control.category,
        control.status.upper(),
        control.owner,
        control_id
    ))

    result = cursor.fetchone()

    if result is None:
        cursor.close()
        conn.close()
        return {"message": "Control not found"}

    policy_note = (
        f" Linked policy updated to policy_id {control.policy_id}."
        if control.policy_id is not None else " Linked policy cleared."
    )
    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="UPDATED_CONTROL",
        target_type="control",
        target_id=control_id,
        description=f"Control '{control.control_code}' updated.{policy_note}"
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance control updated successfully",
        "control_id": control_id,
        "control_code": control.control_code,
        "framework_id": control.framework_id,
        "policy_id": control.policy_id
    }


# 9. DELETE /compliance/controls/{control_id}
# Deletes a compliance control.
# Records the deletion in compliance_audit_history before removing it.
# Role: ADMIN only (destructive action).
# -----------------------------------------------------------------------------

@app.delete("/compliance/controls/{control_id}")
def delete_compliance_control(control_id: int, role: str = "VIEWER"):

    if role.upper() != "ADMIN":
        return {
            "authorized": False,
            "message": "Only ADMIN can delete compliance controls"
        }

    conn = get_connection()
    cursor = conn.cursor()

    # Fetch code for audit log before deleting
    cursor.execute("""
        SELECT control_code, control_name
        FROM compliance_controls
        WHERE control_id = %s;
    """, (control_id,))

    row = cursor.fetchone()

    if row is None:
        cursor.close()
        conn.close()
        return {"message": "Control not found"}

    control_code = row[0]
    control_name = row[1]

    # Log BEFORE delete so the FK target still exists
    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="DELETED_CONTROL",
        target_type="control",
        target_id=control_id,
        description=f"Control '{control_code}' ({control_name}) deleted."
    )

    cursor.execute("""
        DELETE FROM compliance_controls
        WHERE control_id = %s;
    """, (control_id,))

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance control deleted successfully",
        "control_id": control_id,
        "control_code": control_code
    }


# =============================================================================
# ASSESSMENTS
# =============================================================================

# 10. GET /compliance/assessments
# Returns all assessments with their control and framework details.
# -----------------------------------------------------------------------------

@app.get("/compliance/assessments")
def get_compliance_assessments():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            a.assessment_id,
            a.control_id,
            c.control_code,
            c.control_name,
            f.framework_id,
            f.name              AS framework_name,
            a.assessed_by,
            a.result,
            a.score,
            a.notes,
            a.next_review_date,
            a.assessment_date
        FROM compliance_assessments a
        JOIN compliance_controls c
            ON a.control_id = c.control_id
        JOIN compliance_frameworks f
            ON c.framework_id = f.framework_id
        ORDER BY a.assessment_id DESC;
    """)

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    assessments = []
    for row in rows:
        assessments.append({
            "assessment_id":    row[0],
            "control_id":      row[1],
            "control_code":    row[2],
            "control_name":    row[3],
            "framework_id":    row[4],
            "framework_name":  row[5],
            "assessed_by":     row[6],
            "result":          row[7],
            "score":           row[8],
            "notes":           row[9],
            "next_review_date": row[10],
            "assessed_at":     row[11]  # DB column: assessment_date
        })

    return {"assessments": assessments}


# 11. POST /compliance/assessments
# Creates a new compliance assessment for a given control.
# Validates control_id exists and result value.
# Records creation in compliance_audit_history.
# Role: ADMIN or POLICY_MANAGER only.
# -----------------------------------------------------------------------------

@app.post("/compliance/assessments")
def create_compliance_assessment(assessment: ComplianceAssessment, role: str = "VIEWER"):

    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can create compliance assessments"
        }

    valid_results = ["PASS", "FAIL", "PARTIAL", "NOT_ASSESSED"]
    if assessment.result.upper() not in valid_results:
        return {"message": f"Result must be one of: {', '.join(valid_results)}"}

    if not assessment.assessed_by.strip():
        return {"message": "assessed_by is required"}

    conn = get_connection()
    cursor = conn.cursor()

    # Validate control exists
    cursor.execute("""
        SELECT control_id, control_code
        FROM compliance_controls
        WHERE control_id = %s;
    """, (assessment.control_id,))

    control_row = cursor.fetchone()

    if control_row is None:
        cursor.close()
        conn.close()
        return {"message": f"Control ID {assessment.control_id} not found"}

    cursor.execute("""
        INSERT INTO compliance_assessments (
            control_id,
            assessed_by,
            result,
            score,
            notes,
            next_review_date
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING assessment_id;
    """, (
        assessment.control_id,
        assessment.assessed_by.strip(),
        assessment.result.upper(),
        assessment.score,
        assessment.notes,
        assessment.next_review_date
    ))

    assessment_id = cursor.fetchone()[0]

    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="CREATED_ASSESSMENT",
        target_type="assessment",
        target_id=assessment_id,
        description=(
            f"Assessment created for control '{control_row[1]}' "
            f"(control_id {assessment.control_id}). Result: {assessment.result.upper()}."
        )
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance assessment created successfully",
        "assessment_id": assessment_id,
        "control_id": assessment.control_id,
        "result": assessment.result.upper()
    }


# GET /compliance/controls/{control_id}/assessments
# Returns all assessments for a specific control.
# -----------------------------------------------------------------------------

@app.get("/compliance/controls/{control_id}/assessments")
def get_control_assessments(control_id: int):
    conn = get_connection()
    cursor = conn.cursor()

    # Validate control exists
    cursor.execute("""
        SELECT control_id, control_code, control_name
        FROM compliance_controls
        WHERE control_id = %s;
    """, (control_id,))
    control_row = cursor.fetchone()

    if control_row is None:
        cursor.close()
        conn.close()
        return {"message": f"Control ID {control_id} not found"}

    cursor.execute("""
        SELECT
            a.assessment_id,
            a.control_id,
            c.control_code,
            c.control_name,
            f.framework_id,
            f.name              AS framework_name,
            a.assessed_by,
            a.result,
            a.score,
            a.notes,
            a.next_review_date,
            a.assessment_date
        FROM compliance_assessments a
        JOIN compliance_controls c
            ON a.control_id = c.control_id
        JOIN compliance_frameworks f
            ON c.framework_id = f.framework_id
        WHERE a.control_id = %s
        ORDER BY a.assessment_id DESC;
    """, (control_id,))

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    assessments = []
    for row in rows:
        assessments.append({
            "assessment_id":    row[0],
            "control_id":       row[1],
            "control_code":     row[2],
            "control_name":     row[3],
            "framework_id":     row[4],
            "framework_name":   row[5],
            "assessed_by":      row[6],
            "result":           row[7],
            "score":            row[8],
            "notes":            row[9],
            "next_review_date": row[10],
            "assessed_at":      row[11]
        })

    return {
        "control_id": control_id,
        "control_code": control_row[1],
        "assessments": assessments
    }


# POST /compliance/controls/{control_id}/assessments
# Creates a new assessment for a specific control.
# -----------------------------------------------------------------------------

@app.post("/compliance/controls/{control_id}/assessments")
def create_control_assessment(control_id: int, assessment: ComplianceAssessment, role: str = "VIEWER"):

    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can create compliance assessments"
        }

    valid_results = ["PASS", "FAIL", "PARTIAL", "NOT_ASSESSED"]
    if assessment.result.upper() not in valid_results:
        return {"message": f"Result must be one of: {', '.join(valid_results)}"}

    if not assessment.assessed_by.strip():
        return {"message": "assessed_by is required"}

    conn = get_connection()
    cursor = conn.cursor()

    # Validate control exists
    cursor.execute("""
        SELECT control_id, control_code
        FROM compliance_controls
        WHERE control_id = %s;
    """, (control_id,))

    control_row = cursor.fetchone()

    if control_row is None:
        cursor.close()
        conn.close()
        return {"message": f"Control ID {control_id} not found"}

    cursor.execute("""
        INSERT INTO compliance_assessments (
            control_id,
            assessed_by,
            result,
            score,
            notes,
            next_review_date
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING assessment_id;
    """, (
        control_id,
        assessment.assessed_by.strip(),
        assessment.result.upper(),
        assessment.score,
        assessment.notes,
        assessment.next_review_date
    ))

    assessment_id = cursor.fetchone()[0]

    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="CREATED_ASSESSMENT",
        target_type="assessment",
        target_id=assessment_id,
        description=(
            f"Assessment created for control '{control_row[1]}' "
            f"(control_id {control_id}). Result: {assessment.result.upper()}."
        )
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance assessment created successfully",
        "assessment_id": assessment_id,
        "control_id": control_id,
        "result": assessment.result.upper()
    }



# =============================================================================
# EVIDENCE
# =============================================================================

# 12. GET /compliance/evidence
# Returns all evidence records with their linked assessment and control info.
# -----------------------------------------------------------------------------

@app.get("/compliance/evidence")
def get_compliance_evidence():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            e.evidence_id,
            e.assessment_id,
            a.result          AS assessment_result,
            e.audit_log_id,
            e.evidence_type,
            e.title,
            e.description,
            e.collected_by,
            e.collected_at,
            c.control_id,
            c.control_code,
            c.control_name
        FROM compliance_evidence e
        JOIN compliance_assessments a
            ON e.assessment_id = a.assessment_id
        JOIN compliance_controls c
            ON a.control_id = c.control_id
        ORDER BY e.evidence_id DESC;
    """)

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    evidence_list = []
    for row in rows:
        evidence_list.append({
            "evidence_id":        row[0],
            "assessment_id":      row[1],
            "assessment_result":  row[2],
            "audit_log_id":       row[3],
            "evidence_type":      row[4],
            "title":              row[5],
            "description":        row[6],
            "collected_by":       row[7],
            "collected_at":       row[8],
            "control_id":         row[9],
            "control_code":       row[10],
            "control_name":       row[11]
        })

    return {"evidence": evidence_list}


# 13. POST /compliance/evidence
# Adds a new evidence record linked to a compliance assessment.
# Validates assessment_id exists and evidence_type value.
# Records creation in compliance_audit_history.
# Role: ADMIN or POLICY_MANAGER only.
# -----------------------------------------------------------------------------

@app.post("/compliance/evidence")
def create_compliance_evidence(evidence: ComplianceEvidence, role: str = "VIEWER"):

    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can add compliance evidence"
        }

    valid_types = ["MANUAL", "AUTOMATED", "POLICY_LOG", "DOCUMENT", "SCREENSHOT"]
    if evidence.evidence_type.upper() not in valid_types:
        return {"message": f"evidence_type must be one of: {', '.join(valid_types)}"}

    evidence_title = (evidence.title or evidence.message or "").strip()
    if not evidence_title:
        return {"message": "title or message is required"}

    if evidence.assessment_id is None:
        return {"message": "assessment_id is required"}

    conn = get_connection()
    cursor = conn.cursor()

    # Validate assessment exists
    cursor.execute("""
        SELECT assessment_id
        FROM compliance_assessments
        WHERE assessment_id = %s;
    """, (evidence.assessment_id,))

    if cursor.fetchone() is None:
        cursor.close()
        conn.close()
        return {"message": f"Assessment ID {evidence.assessment_id} not found"}

    # Validate audit_log_id if supplied
    if evidence.audit_log_id is not None:
        cursor.execute("""
            SELECT audit_id
            FROM policy_audit_log
            WHERE audit_id = %s;
        """, (evidence.audit_log_id,))

        if cursor.fetchone() is None:
            cursor.close()
            conn.close()
            return {"message": f"Audit log ID {evidence.audit_log_id} not found"}

    cursor.execute("""
        INSERT INTO compliance_evidence (
            assessment_id,
            audit_log_id,
            evidence_type,
            title,
            description,
            collected_by
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING evidence_id;
    """, (
        evidence.assessment_id,
        evidence.audit_log_id,
        evidence.evidence_type.upper(),
        evidence_title,
        evidence.description,
        evidence.collected_by
    ))

    evidence_id = cursor.fetchone()[0]

    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="ADDED_EVIDENCE",
        target_type="evidence",
        target_id=evidence_id,
        description=(
            f"Evidence '{evidence_title}' added to assessment_id "
            f"{evidence.assessment_id}. Type: {evidence.evidence_type.upper()}."
        )
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance evidence added successfully",
        "evidence_id": evidence_id,
        "assessment_id": evidence.assessment_id,
        "evidence_type": evidence.evidence_type.upper()
    }


# GET /compliance/assessments/{assessment_id}/evidence
# Returns all evidence linked to a specific assessment.
# -----------------------------------------------------------------------------

@app.get("/compliance/assessments/{assessment_id}/evidence")
def get_assessment_evidence(assessment_id: int):
    conn = get_connection()
    cursor = conn.cursor()

    # Validate assessment exists and fetch context
    cursor.execute("""
        SELECT
            a.assessment_id,
            a.result,
            c.control_id,
            c.control_code,
            c.control_name
        FROM compliance_assessments a
        JOIN compliance_controls c
            ON a.control_id = c.control_id
        WHERE a.assessment_id = %s;
    """, (assessment_id,))

    assessment_row = cursor.fetchone()

    if assessment_row is None:
        cursor.close()
        conn.close()
        return {"message": f"Assessment ID {assessment_id} not found"}

    cursor.execute("""
        SELECT
            e.evidence_id,
            e.assessment_id,
            a.result          AS assessment_result,
            e.audit_log_id,
            e.evidence_type,
            e.title,
            e.description,
            e.collected_by,
            e.collected_at,
            c.control_id,
            c.control_code,
            c.control_name
        FROM compliance_evidence e
        JOIN compliance_assessments a
            ON e.assessment_id = a.assessment_id
        JOIN compliance_controls c
            ON a.control_id = c.control_id
        WHERE e.assessment_id = %s
        ORDER BY e.evidence_id DESC;
    """, (assessment_id,))

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    evidence_list = []
    for row in rows:
        evidence_list.append({
            "evidence_id":        row[0],
            "assessment_id":      row[1],
            "assessment_result":  row[2],
            "audit_log_id":       row[3],
            "evidence_type":      row[4],
            "title":              row[5],
            "description":        row[6],
            "collected_by":       row[7],
            "collected_at":       row[8],
            "control_id":         row[9],
            "control_code":       row[10],
            "control_name":       row[11]
        })

    return {
        "assessment_id":     assessment_id,
        "assessment_result": assessment_row[1],
        "control_id":        assessment_row[2],
        "control_code":      assessment_row[3],
        "control_name":      assessment_row[4],
        "evidence":          evidence_list
    }


# POST /compliance/assessments/{assessment_id}/evidence
# Creates a new evidence record linked to a specific assessment.
# -----------------------------------------------------------------------------

@app.post("/compliance/assessments/{assessment_id}/evidence")
def create_assessment_evidence(assessment_id: int, evidence: ComplianceEvidence, role: str = "VIEWER"):

    if role.upper() not in ["ADMIN", "POLICY_MANAGER"]:
        return {
            "authorized": False,
            "message": "Only ADMIN or POLICY_MANAGER can add compliance evidence"
        }

    valid_types = ["MANUAL", "AUTOMATED", "POLICY_LOG", "DOCUMENT", "SCREENSHOT"]
    if evidence.evidence_type.upper() not in valid_types:
        return {"message": f"evidence_type must be one of: {', '.join(valid_types)}"}

    evidence_title = (evidence.title or evidence.message or "").strip()
    if not evidence_title:
        return {"message": "title or message is required"}

    conn = get_connection()
    cursor = conn.cursor()

    # Validate assessment exists
    cursor.execute("""
        SELECT assessment_id
        FROM compliance_assessments
        WHERE assessment_id = %s;
    """, (assessment_id,))

    if cursor.fetchone() is None:
        cursor.close()
        conn.close()
        return {"message": f"Assessment ID {assessment_id} not found"}

    # Validate audit_log_id if supplied
    if evidence.audit_log_id is not None:
        cursor.execute("""
            SELECT audit_id
            FROM policy_audit_log
            WHERE audit_id = %s;
        """, (evidence.audit_log_id,))

        if cursor.fetchone() is None:
            cursor.close()
            conn.close()
            return {"message": f"Audit log ID {evidence.audit_log_id} not found"}

    cursor.execute("""
        INSERT INTO compliance_evidence (
            assessment_id,
            audit_log_id,
            evidence_type,
            title,
            description,
            collected_by
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING evidence_id;
    """, (
        assessment_id,
        evidence.audit_log_id,
        evidence.evidence_type.upper(),
        evidence_title,
        evidence.description,
        evidence.collected_by
    ))

    evidence_id = cursor.fetchone()[0]

    _log_compliance_action(
        cursor,
        actor=role.upper(),
        action="ADDED_EVIDENCE",
        target_type="evidence",
        target_id=evidence_id,
        description=(
            f"Evidence '{evidence_title}' added to assessment_id "
            f"{assessment_id}. Type: {evidence.evidence_type.upper()}."
        )
    )

    conn.commit()
    cursor.close()
    conn.close()

    return {
        "message": "Compliance evidence added successfully",
        "evidence_id": evidence_id,
        "assessment_id": assessment_id,
        "evidence_type": evidence.evidence_type.upper()
    }


# GET /compliance/evidence/from-audit-logs/{control_id}
# Retrieves candidate compliance evidence from policy audit logs for a control.
# -----------------------------------------------------------------------------

@app.get("/compliance/evidence/from-audit-logs/{control_id}")
def get_evidence_from_audit_logs(control_id: int):
    conn = get_connection()
    cursor = conn.cursor()

    # Validate control exists
    cursor.execute("""
        SELECT control_id, control_code, control_name, policy_id
        FROM compliance_controls
        WHERE control_id = %s;
    """, (control_id,))

    control_row = cursor.fetchone()

    if control_row is None:
        cursor.close()
        conn.close()
        return {"message": f"Control ID {control_id} not found"}

    policy_id = control_row[3]

    if policy_id is None:
        cursor.close()
        conn.close()
        return {
            "control_id": control_id,
            "control_code": control_row[1],
            "control_name": control_row[2],
            "policy_id": None,
            "audit_log_count": 0,
            "audit_logs": [],
            "message": f"Control ID {control_id} has no linked policy"
        }

    cursor.execute("""
        SELECT
            l.audit_id,
            l.policy_id,
            p.rule_id,
            p.policy_name,
            l.actor,
            l.device_id,
            l.event_timestamp,
            l.outcome,
            l.channel,
            l.data_class,
            l.destination,
            l.risk_score,
            l.explanation
        FROM policy_audit_log l
        LEFT JOIN policies p
            ON l.policy_id = p.policy_id
        WHERE l.policy_id = %s
        ORDER BY l.event_timestamp DESC;
    """, (policy_id,))

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    candidate_evidence = []
    for row in rows:
        candidate_evidence.append({
            "audit_log_id":            row[0],
            "policy_id":               row[1],
            "rule_id":                 row[2],
            "policy_name":             row[3],
            "actor":                   row[4],
            "device_id":              row[5],
            "timestamp":               row[6],
            "outcome":                 row[7],
            "channel":                 row[8],
            "data_class":              row[9],
            "destination":             row[10],
            "risk_score":              row[11],
            "explanation":             row[12],
            "suggested_evidence_type": "POLICY_LOG",
            "suggested_title":         f"DLP Audit Log #{row[0]} ({row[7]} - {row[8]})",
            "suggested_description":   f"Audit log record for rule {row[2]} ({row[3]}). Outcome: {row[7]}, Channel: {row[8]}, Risk Score: {row[11]}."
        })

    return {
        "control_id": control_id,
        "control_code": control_row[1],
        "control_name": control_row[2],
        "policy_id": policy_id,
        "audit_log_count": len(candidate_evidence),
        "audit_logs": candidate_evidence
    }


# =============================================================================



# =============================================================================



# =============================================================================
# AUDIT HISTORY
# =============================================================================

# 14. GET /compliance/audit-history
# Returns the full compliance audit trail, newest-first.
# No role restriction — all authenticated users may read the audit log.
# -----------------------------------------------------------------------------

@app.get("/compliance/audit-history")
def get_compliance_audit_history():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            history_id,
            actor,
            action,
            target_type,
            target_id,
            description,
            timestamp
        FROM compliance_audit_history
        ORDER BY timestamp DESC;
    """)

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    history = []
    for row in rows:
        history.append({
            "history_id":   row[0],
            "actor":        row[1],
            "action":       row[2],
            "target_type":  row[3],
            "target_id":    row[4],
            "description":  row[5],
            "created_at":   row[6]  # DB column: timestamp
        })

    return {"audit_history": history}


# =============================================================================
# SUMMARY & KPIS
# =============================================================================

# 15. GET /compliance/summary
# Returns summary and KPI statistics for frameworks, controls, assessments, and evidence.
# -----------------------------------------------------------------------------

@app.get("/compliance/summary")
def get_compliance_summary():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM compliance_frameworks;")
    total_frameworks = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM compliance_controls;")
    total_controls = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM compliance_evidence;")
    total_evidence = cursor.fetchone()[0]

    cursor.execute("""
        SELECT
            COUNT(*) AS total_assessments,
            COALESCE(SUM(CASE WHEN UPPER(result) = 'PASS' THEN 1 ELSE 0 END), 0) AS passed_assessments,
            COALESCE(SUM(CASE WHEN UPPER(result) = 'FAIL' THEN 1 ELSE 0 END), 0) AS failed_assessments,
            COALESCE(SUM(CASE WHEN UPPER(result) = 'PARTIAL' THEN 1 ELSE 0 END), 0) AS partial_assessments,
            COALESCE(SUM(CASE WHEN UPPER(result) = 'NOT_ASSESSED' THEN 1 ELSE 0 END), 0) AS not_assessed
        FROM compliance_assessments;
    """)
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    total_assessments = row[0] or 0
    passed_assessments = int(row[1] or 0)
    failed_assessments = int(row[2] or 0)
    partial_assessments = int(row[3] or 0)
    not_assessed = int(row[4] or 0)

    if total_assessments > 0:
        compliance_percentage = round((passed_assessments / total_assessments) * 100.0, 2)
    else:
        compliance_percentage = 0.0

    return {
        "total_frameworks": total_frameworks,
        "total_controls": total_controls,
        "total_assessments": total_assessments,
        "passed_assessments": passed_assessments,
        "failed_assessments": failed_assessments,
        "partial_assessments": partial_assessments,
        "not_assessed": not_assessed,
        "total_evidence": total_evidence,
        "compliance_percentage": compliance_percentage
    }

