// Global Application State
const state = {
    posture: "WARNING", // WARNING or SECURE
    score: 68,
    activeVulnerabilities: 4,
    logsPaused: false,
    scanProgress: 0,
    isScanning: false,
    activeTab: "dashboard",
    currentTfFile: "iam",
    isTfRunning: false,
    isPipelineRunning: false,
    activeFramework: "cis",
    
    // AWS Simulated Assets
    assets: [
        { id: "s3://production-customer-data", type: "S3 Bucket", exposure: "CRITICAL", status: "Publicly Exposed", remediation: "Enable S3 Block Public Access" },
        { id: "s3://cloudtrail-audit-logs-9821", type: "S3 Bucket", exposure: "HIGH", status: "No Encryption", remediation: "Apply KMS Encryption" },
        { id: "sg-0219db8a29 (Web-Traffic)", type: "Security Group", exposure: "HIGH", status: "SSH Port 22 Open to 0.0.0.0/0", remediation: "Restrict Access to Bastion Host" },
        { id: "iam://DevOps-AssumeRole-Policy", type: "IAM Policy", exposure: "CRITICAL", status: "Wildcard Admin Escalation Risk", remediation: "Apply Least Privilege Restrictions" },
        { id: "iam://developer-user-01", type: "IAM User", exposure: "MEDIUM", status: "MFA Disabled", remediation: "Enforce IAM MFA Policy" },
        { id: "s3://public-assets-static", type: "S3 Bucket", exposure: "LOW", status: "Public Read Allowed", remediation: "Verify CORS Configuration" },
        { id: "ec2://bastion-host-01", type: "EC2 Instance", exposure: "COMPLIANT", status: "Secure Access", remediation: "None" },
        { id: "iam://Security-Auditor-Role", type: "IAM Role", exposure: "COMPLIANT", status: "Least Privilege Approved", remediation: "None" }
    ],
    
    // Active alerts shown on Dashboard
    alerts: [
        { id: "alt-01", severity: "critical", title: "Publicly Accessible S3 Bucket", desc: "Bucket s3://production-customer-data has public ACLs enabled allowing anonymous read access.", service: "S3", time: "10 mins ago" },
        { id: "alt-02", severity: "critical", title: "IAM Privilege Escalation Path", desc: "Policy DevOps-AssumeRole-Policy permits iam:CreatePolicyVersion with '*' resources, risking Root takeover.", service: "IAM", time: "14 mins ago" },
        { id: "alt-03", severity: "warning", title: "Exposed Administrative Interface", desc: "Security Group sg-0219db8a29 permits inbound SSH traffic (Port 22) from all IPs (0.0.0.0/0).", service: "EC2", time: "22 mins ago" },
        { id: "alt-04", severity: "warning", title: "Root Account MFA Disabled", desc: "AWS Account Root user does not have Multi-Factor Authentication enabled.", service: "IAM", time: "1 hour ago" }
    ]
};

// Terraform Template Codes (Unsecure vs Secure versions based on state)
const tfTemplates = {
    unsecured: {
        iam: `# iam.tf
resource "aws_iam_policy" "devops_assume_policy" {
  name        = "DevOps-AssumeRole-Policy"
  description = "Allows access to assume roles"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = [
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion",
          "iam:PassRole"
        ]
        Resource = "*" # Critical Privilege Escalation Vector!
      }
    ]
  })
}

resource "aws_iam_user" "dev_user" {
  name = "developer-user-01"
}`,
        s3: `# s3_buckets.tf
resource "aws_s3_bucket" "customer_data" {
  bucket = "production-customer-data"
}

# Vulnerable: bucket policy permits everyone access
resource "aws_s3_bucket_policy" "allow_public_read" {
  bucket = aws_s3_bucket.customer_data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "\${aws_s3_bucket.customer_data.arn}/*"
      }
    ]
  })
}`,
        security_groups: `# security_groups.tf
resource "aws_security_group" "web_traffic" {
  name        = "sg-0219db8a29"
  description = "Allow inbound web & ssh traffic"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # Vulnerability: Exposed Port 22
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`
    },
    secured: {
        iam: `# iam.tf
# Secure Version: Enforced Least Privilege Role-based controls
resource "aws_iam_policy" "devops_assume_policy" {
  name        = "DevOps-AssumeRole-Policy"
  description = "Allows DevOps access only to specified project roles"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = [
          "iam:PassRole"
        ]
        Resource = "arn:aws:iam::123456789012:role/Project-DevOps-*" 
      }
    ]
  })
}

resource "aws_iam_user" "dev_user" {
  name = "developer-user-01"
}

# MFA Enforcement Policy Attached
resource "aws_iam_user_policy_attachment" "enforce_mfa" {
  user       = aws_iam_user.dev_user.name
  policy_arn = "arn:aws:iam::aws:policy/IAMUserSSHKeys"
}`,
        s3: `# s3_buckets.tf
# Secure Version: KMS-Encrypted Private Bucket
resource "aws_s3_bucket" "customer_data" {
  bucket = "production-customer-data"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_kms" {
  bucket = aws_s3_bucket.customer_data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

# Explicit Public Block Applied
resource "aws_s3_bucket_public_access_block" "block_public" {
  bucket = aws_s3_bucket.customer_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`,
        security_groups: `# security_groups.tf
# Secure Version: SSH restricted to Bastion IP range
resource "aws_security_group" "web_traffic" {
  name        = "sg-0219db8a29"
  description = "Allow inbound web traffic, SSH restricted"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.1.50/32"] # Restrict to Bastion Host IP only
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`
    }
};

// Preset policies for IAM Validator Editor
const iamPresets = {
    compromised: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:PassRole"
      ],
      "Resource": "*"
    }
  ]
}`,
    "s3-public": `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowPublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::production-customer-data/*",
        "arn:aws:s3:::production-customer-data"
      ]
    }
  ]
}`,
    "secure-read": `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "RestrictedS3ReadOnly",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": "arn:aws:s3:::production-customer-data/*",
      "Condition": {
        "StringEquals": {
          "aws:PrincipalOrgID": "o-xyz12345"
        }
      }
    }
  ]
}`
};

// Mock CloudTrail Log Pool
const logPool = [
    { service: "IAM", event: "CreatePolicyVersion", user: "developer-user-01", meta: "DevOps-AssumeRole-Policy", status: "SUCCESS" },
    { service: "S3", event: "PutBucketPolicy", user: "developer-user-01", meta: "production-customer-data", status: "WARN", details: "Public Read Access Granted" },
    { service: "EC2", event: "AuthorizeSecurityGroupIngress", user: "developer-user-01", meta: "sg-0219db8a29 (Port 22, Source: 0.0.0.0/0)", status: "WARN", details: "Port 22 Exposed to Internet" },
    { service: "STS", event: "AssumeRole", user: "developer-user-01", meta: "Project-Admin-Access", status: "SUCCESS" },
    { service: "IAM", event: "DeactivateMFADevice", user: "root_user", meta: "AWS Root MFA Device", status: "CRITICAL", details: "MFA Disabled" },
    { service: "EC2", event: "RunInstances", user: "developer-user-01", meta: "t3.xlarge (Instance: i-0e319bf8)", status: "SUCCESS" },
    { service: "S3", event: "GetBucketPolicyStatus", user: "security-audit-role", meta: "production-customer-data", status: "INFO", details: "IsPublic: true" },
    { service: "IAM", event: "UpdateAssumeRolePolicy", user: "developer-user-01", meta: "Security-Auditor-Role", status: "SUCCESS" },
    { service: "CloudTrail", event: "StopLogging", user: "root_user", meta: "Trail-Main", status: "REJECTED", details: "Blocked by Guardrail" },
    { service: "EC2", event: "DeleteFlowLogs", user: "unknown-identity", meta: "vpc-02189d81", status: "CRITICAL", details: "Unauthorized deletion attempt" }
];

const logPoolSecure = [
    { service: "S3", event: "PutBucketPublicAccessBlock", user: "Terraform", meta: "production-customer-data", status: "SUCCESS", details: "Public Access Blocked" },
    { service: "IAM", event: "PutUserPolicy", user: "Terraform", meta: "developer-user-01", status: "SUCCESS", details: "Restricted Policy Applied" },
    { service: "EC2", event: "RevokeSecurityGroupIngress", user: "Terraform", meta: "sg-0219db8a29 (Port 22, Source: 0.0.0.0/0)", status: "SUCCESS" },
    { service: "EC2", event: "AuthorizeSecurityGroupIngress", user: "Terraform", meta: "sg-0219db8a29 (Port 22, Source: 10.0.1.50/32)", status: "SUCCESS" },
    { service: "S3", event: "PutBucketEncryption", user: "Terraform", meta: "cloudtrail-audit-logs-9821", status: "SUCCESS", details: "KMS Enforced" },
    { service: "IAM", event: "EnableMFADevice", user: "root_user", meta: "Virtual MFA Device", status: "SUCCESS" },
    { service: "S3", event: "GetObject", user: "Security-Auditor-Role", meta: "production-customer-data/file.pdf", status: "SUCCESS", details: "Authorized read" },
    { service: "IAM", event: "GetPolicyVersion", user: "security-audit-role", meta: "DevOps-AssumeRole-Policy", status: "SUCCESS" }
];

// Initialize Application
document.addEventListener("DOMContentLoaded", () => {
    setupTabNavigation();
    initClock();
    setupCloudTrailStream();
    setupAssetScanner();
    setupIAMAnalyzer();
    setupTerraformWorkspace();
    setupDevSecOpsPipeline();
    setupComplianceTab();
    
    // Initial Render
    renderDashboard();
    renderAssetTable("all");
    drawIAMGraph();
});

// 1. Core Clock UI
function initClock() {
    const updateTime = () => {
        const now = new Date();
        const timeStr = now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
        document.getElementById("current-time").textContent = timeStr;
    };
    updateTime();
    setInterval(updateTime, 1000);
}

// 2. Tab Routing
function setupTabNavigation() {
    const tabs = document.querySelectorAll(".nav-tab");
    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            tabs.forEach(t => t.classList.remove("active"));
            tab.classList.add("active");
            
            const targetTab = tab.getAttribute("data-tab");
            state.activeTab = targetTab;
            
            document.querySelectorAll(".tab-content").forEach(content => {
                content.classList.remove("active");
            });
            document.getElementById(targetTab).classList.add("active");
            
            // Tab-specific initializations
            if (targetTab === "iam-analyzer") {
                drawIAMGraph();
            }
        });
    });
}

// 3. CloudTrail Log Stream
function setupCloudTrailStream() {
    const logBody = document.getElementById("log-stream-body");
    const toggleBtn = document.getElementById("btn-toggle-logs");
    const clearBtn = document.getElementById("btn-clear-logs");
    
    // Seed initial logs
    for (let i = 0; i < 8; i++) {
        logBody.appendChild(generateRandomLogNode());
    }
    logBody.scrollTop = logBody.scrollHeight;
    
    // Toggle play/pause
    toggleBtn.addEventListener("click", () => {
        state.logsPaused = !state.logsPaused;
        toggleBtn.innerHTML = state.logsPaused ? `<i class="fa-solid fa-play"></i>` : `<i class="fa-solid fa-pause"></i>`;
        toggleBtn.title = state.logsPaused ? "Resume Stream" : "Pause Stream";
    });
    
    // Clear logs
    clearBtn.addEventListener("click", () => {
        logBody.innerHTML = `<div style="color: var(--text-muted); font-family: var(--font-mono); font-size: 0.8rem;">Logs cleared. Resuming audit logging...</div>`;
    });
    
    // Log emission loop
    setInterval(() => {
        if (!state.logsPaused) {
            logBody.appendChild(generateRandomLogNode());
            if (logBody.children.length > 50) {
                logBody.removeChild(logBody.firstChild);
            }
            logBody.scrollTop = logBody.scrollHeight;
        }
    }, 1500);
}

function generateRandomLogNode() {
    const now = new Date();
    const timestamp = now.toISOString().substring(11, 19);
    
    const pool = state.posture === "WARNING" ? logPool : logPoolSecure;
    const entry = pool[Math.floor(Math.random() * pool.length)];
    
    const logRow = document.createElement("div");
    logRow.className = "log-entry";
    
    let statusClass = "log-event";
    if (entry.status === "WARN") statusClass = "log-event warn";
    if (entry.status === "CRITICAL" || entry.status === "REJECTED") statusClass = "log-event error";
    
    logRow.innerHTML = `
        <span class="log-time">[${timestamp}]</span>
        <span class="log-service">[${entry.service}]</span>
        <span class="log-user">${entry.user}</span>
        <span class="log-action">-> ${entry.event}</span>
        <span class="${statusClass}">(${entry.status})</span>
        <span class="log-meta">${entry.meta} ${entry.details ? `| ${entry.details}` : ''}</span>
    `;
    return logRow;
}

// 4. Dashboard Stats Renderer
function renderDashboard() {
    const scoreVal = document.getElementById("stat-score");
    const vulnVal = document.getElementById("stat-vulns");
    const trendContainer = document.getElementById("score-trend-container");
    const trendIcon = document.getElementById("score-trend-icon");
    const trendText = document.getElementById("score-trend-text");
    const statusDot = document.getElementById("status-dot");
    const statusText = document.getElementById("status-text");
    const vulnFooter = document.getElementById("vuln-footer");
    
    scoreVal.textContent = `${state.score}%`;
    vulnVal.textContent = state.activeVulnerabilities;
    
    if (state.posture === "WARNING") {
        scoreVal.style.color = "var(--color-warning)";
        vulnVal.className = "stat-value text-danger";
        trendContainer.className = "stat-footer trend-negative";
        trendIcon.className = "fa-solid fa-circle-down";
        trendText.textContent = "Action Required (CIS AWS V1.4)";
        vulnFooter.innerHTML = `<i class="fa-solid fa-shield-virus"></i> 2 Critical | 2 High Severity`;
        
        statusDot.style.backgroundColor = "var(--color-warning)";
        statusDot.style.boxShadow = "0 0 8px var(--color-warning)";
        statusText.textContent = "POSTURE: WARNING";
    } else {
        scoreVal.style.color = "var(--color-success)";
        vulnVal.className = "stat-value text-success";
        trendContainer.className = "stat-footer trend-positive";
        trendIcon.className = "fa-solid fa-circle-up";
        trendText.textContent = "Compliant & Secure (CIS AWS V1.4)";
        vulnFooter.innerHTML = `<i class="fa-solid fa-shield-halved text-success"></i> All mitigations active`;
        
        statusDot.style.backgroundColor = "var(--color-success)";
        statusDot.style.boxShadow = "0 0 8px var(--color-success)";
        statusText.textContent = "POSTURE: SECURE";
    }
    
    // Render alerts
    const alertsContainer = document.getElementById("active-alerts-container");
    alertsContainer.innerHTML = "";
    
    if (state.alerts.length === 0) {
        alertsContainer.innerHTML = `
            <div style="text-align: center; color: var(--text-muted); padding: 3rem 1rem;">
                <i class="fa-solid fa-square-check" style="font-size: 2.5rem; color: var(--color-success); margin-bottom: 1rem;"></i>
                <p>No active threats detected. All audited infrastructure assets meet least privilege compliance requirements.</p>
            </div>
        `;
    } else {
        state.alerts.forEach(alert => {
            const card = document.createElement("div");
            card.className = `alert-card ${alert.severity}`;
            card.innerHTML = `
                <div class="alert-icon">
                    <i class="${alert.severity === 'critical' ? 'fa-solid fa-radiation' : 'fa-solid fa-triangle-exclamation'}"></i>
                </div>
                <div class="alert-info">
                    <div class="alert-title">${alert.title}</div>
                    <div class="alert-desc">${alert.desc}</div>
                    <div class="alert-meta">
                        <span class="alert-badge">${alert.severity}</span>
                        <span>Service: ${alert.service}</span>
                        <span><i class="fa-regular fa-clock"></i> ${alert.time}</span>
                    </div>
                </div>
            `;
            alertsContainer.appendChild(card);
        });
    }
}

// 5. Asset Scanner Tab
function setupAssetScanner() {
    const triggerBtn = document.getElementById("btn-trigger-scan");
    const scanCircle = document.getElementById("scan-circle-container");
    const scanPct = document.getElementById("scan-pct-value");
    const filters = document.querySelectorAll(".filter-badge");
    
    triggerBtn.addEventListener("click", () => {
        if (state.isScanning) return;
        
        state.isScanning = true;
        triggerBtn.disabled = true;
        scanCircle.classList.add("scanning");
        
        let progress = 0;
        const interval = setInterval(() => {
            progress += 5;
            scanPct.textContent = `${progress}%`;
            
            if (progress >= 100) {
                clearInterval(interval);
                state.isScanning = false;
                triggerBtn.disabled = false;
                scanCircle.classList.remove("scanning");
                scanPct.textContent = "100%";
                
                // Complete scan
                renderAssetTable(document.querySelector(".filter-badge.active").getAttribute("data-filter"));
            }
        }, 100);
    });
    
    // Filter click listeners
    filters.forEach(filter => {
        filter.addEventListener("click", () => {
            filters.forEach(f => f.classList.remove("active"));
            filter.classList.add("active");
            renderAssetTable(filter.getAttribute("data-filter"));
        });
    });
}

function renderAssetTable(filterType) {
    const tableBody = document.getElementById("assets-table-body");
    tableBody.innerHTML = "";
    
    const filteredAssets = state.assets.filter(asset => {
        if (filterType === "all") return true;
        if (filterType === "exposed") return asset.exposure === "CRITICAL" || asset.exposure === "HIGH" || asset.exposure === "MEDIUM";
        if (filterType === "secure") return asset.exposure === "COMPLIANT" || asset.exposure === "LOW";
    });
    
    filteredAssets.forEach(asset => {
        const row = document.createElement("tr");
        
        let ratingClass = "status-cell success";
        if (asset.exposure === "MEDIUM") ratingClass = "status-cell warning";
        if (asset.exposure === "HIGH" || asset.exposure === "CRITICAL") ratingClass = "status-cell danger";
        
        const isSecure = asset.exposure === "COMPLIANT" || asset.exposure === "LOW";
        const badgeClass = isSecure ? "text-success bg-success-subtle" : "text-danger bg-danger-subtle";
        
        row.innerHTML = `
            <td><code style="font-family: var(--font-mono); font-size: 0.8rem;">${asset.id}</code></td>
            <td style="font-weight: 500;">${asset.type}</td>
            <td class="${ratingClass}">${asset.exposure}</td>
            <td><span class="alert-badge" style="background-color: transparent; border: 1px solid currentColor; color: ${isSecure ? 'var(--color-success)' : 'var(--color-error)'}">${asset.status}</span></td>
            <td>
                <button class="btn-primary" style="padding: 0.25rem 0.6rem; font-size: 0.75rem; width: auto; background: rgba(255,255,255,0.05); border: 1px solid var(--border-color); color: var(--text-primary); box-shadow: none;" onclick="showRemediationAlert('${asset.remediation}')">
                    <i class="fa-solid fa-circle-question"></i> View Remediation
                </button>
            </td>
        `;
        tableBody.appendChild(row);
    });
}

window.showRemediationAlert = function(text) {
    alert(`Suggested Infrastructure Correction:\n\n${text}`);
};

// 6. IAM Analyzer Tab
function setupIAMAnalyzer() {
    const selector = document.getElementById("policy-selector");
    const codeArea = document.getElementById("policy-code-area");
    const validateBtn = document.getElementById("btn-validate-policy");
    
    // Set initial preset
    codeArea.value = iamPresets.compromised;
    analyzePolicy(iamPresets.compromised);
    
    selector.addEventListener("change", () => {
        const presetKey = selector.value;
        codeArea.value = iamPresets[presetKey];
        analyzePolicy(iamPresets[presetKey]);
    });
    
    validateBtn.addEventListener("click", () => {
        analyzePolicy(codeArea.value);
    });
}

function analyzePolicy(policyText) {
    const resultsBox = document.getElementById("policy-analysis-results");
    resultsBox.innerHTML = "";
    
    let findings = [];
    
    try {
        const parsed = JSON.parse(policyText);
        const statements = parsed.Statement ? (Array.isArray(parsed.Statement) ? parsed.Statement : [parsed.Statement]) : [];
        
        statements.forEach(stmt => {
            const effect = stmt.Effect;
            const action = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
            const resource = Array.isArray(stmt.Resource) ? stmt.Resource : [stmt.Resource];
            
            if (effect === "Allow") {
                // Check wildcards
                const hasWildcardResource = resource.includes("*");
                const hasWildcardAction = action.includes("*");
                
                // Privilege Escalation triggers
                const privEscalations = [
                    "iam:CreatePolicyVersion", 
                    "iam:SetDefaultPolicyVersion", 
                    "iam:AttachUserPolicy", 
                    "iam:AttachGroupPolicy", 
                    "iam:AttachRolePolicy",
                    "iam:PutUserPolicy",
                    "iam:PutRolePolicy"
                ];
                
                const matchedPrivEscActions = action.filter(act => privEscalations.includes(act));
                
                if (matchedPrivEscActions.length > 0 && hasWildcardResource) {
                    findings.push({
                        type: "danger",
                        icon: "fa-triangle-exclamation",
                        title: "Critical Privilege Escalation Vector Detected",
                        desc: `Policy allows actions [${matchedPrivEscActions.join(", ")}] on wildcard ('*') resources. A user with these permissions can elevate themselves to full Administrator rights.`
                    });
                }
                
                // Public S3 trigger
                if (stmt.Principal === "*" || (stmt.Principal && stmt.Principal.AWS === "*")) {
                    if (action.some(act => act.startsWith("s3:"))) {
                        findings.push({
                            type: "danger",
                            icon: "fa-globe",
                            title: "Global Anonymous Read Permitted",
                            desc: "Principal set to '*' allowing anonymous internet entities to download S3 items without authentication."
                        });
                    }
                }
                
                if (hasWildcardAction && hasWildcardResource) {
                    findings.push({
                        type: "danger",
                        icon: "fa-skull-crossbones",
                        title: "Full Admin Wildcard Policy Found",
                        desc: "Dangerous configuration: Action '*' permitted on resource '*'. Grants unrestricted command capability."
                    });
                }
            }
        });
        
        if (findings.length === 0) {
            findings.push({
                type: "success",
                icon: "fa-circle-check",
                title: "Policy Access Audit Passed",
                desc: "No privilege escalation vectors or anonymous exposures detected. Least privilege scope enforced correctly."
            });
        }
        
    } catch (e) {
        findings.push({
            type: "danger",
            icon: "fa-bug",
            title: "Syntax Error in Policy Document",
            desc: "Failed to parse IAM policy. Validate JSON syntax and curly brackets formatting."
        });
    }
    
    findings.forEach(f => {
        const card = document.createElement("div");
        card.className = `analysis-finding ${f.type}`;
        card.innerHTML = `
            <i class="fa-solid ${f.icon}" style="font-size: 1rem; margin-top: 2px;"></i>
            <div>
                <strong style="display: block;">${f.title}</strong>
                <span>${f.desc}</span>
            </div>
        `;
        resultsBox.appendChild(card);
    });
}

// 7. Render Privilege Escalation Graph
function drawIAMGraph() {
    const container = document.getElementById("graph-nodes");
    const svgLayer = document.getElementById("graph-svg");
    container.innerHTML = "";
    
    // Node Definitions
    const nodes = [
        { id: "usr", label: "dev-user-01", desc: "Compromised User", type: "user", x: 60, y: 150 },
        { id: "pol", label: "DevOps-AssumePolicy", desc: "Custom policy attached", type: "policy", x: 260, y: 150, risk: state.posture === "WARNING" },
        { id: "role", label: "EC2-FullAccessRole", desc: "Simulated Trust Role", type: "role", x: 460, y: 80 },
        { id: "admin", label: "AdministratorAccess", desc: "AWS Root Admin rights", type: "admin", x: 460, y: 220, risk: state.posture === "WARNING" }
    ];
    
    // Draw Nodes
    nodes.forEach(node => {
        const div = document.createElement("div");
        div.className = `graph-node ${node.risk ? 'risky' : ''} ${node.type === 'admin' && state.posture !== 'WARNING' ? 'admin' : ''}`;
        div.style.left = `${node.x}px`;
        div.style.top = `${node.y}px`;
        
        let icon = "fa-user";
        if (node.type === "policy") icon = "fa-file-shield";
        if (node.type === "role") icon = "fa-user-gear";
        if (node.type === "admin") icon = "fa-crown";
        
        div.innerHTML = `
            <div class="graph-node-icon"><i class="fa-solid ${icon}"></i></div>
            <div class="graph-node-title">${node.label}</div>
            <div class="graph-node-desc">${node.desc}</div>
        `;
        
        container.appendChild(div);
    });
    
    // Draw Connections via SVG
    setTimeout(() => {
        const width = svgLayer.clientWidth || 650;
        const height = svgLayer.clientHeight || 350;
        svgLayer.setAttribute("viewBox", `0 0 ${width} ${height}`);
        
        // Clear paths
        svgLayer.innerHTML = "";
        
        const pathData = [
            // User to Policy
            { from: { x: 190, y: 185 }, to: { x: 260, y: 185 }, type: "active" },
            // Policy to Role (Trust check)
            { from: { x: 390, y: 185 }, to: { x: 460, y: 115 }, type: state.posture === "WARNING" ? "normal" : "active" },
            // Policy to Admin (Privilege escalation breach path!)
            { from: { x: 390, y: 185 }, to: { x: 460, y: 255 }, type: state.posture === "WARNING" ? "escalation" : "inactive" }
        ];
        
        pathData.forEach(p => {
            const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
            
            // Draw smooth bezier curves
            const dx = p.to.x - p.from.x;
            const cx1 = p.from.x + dx / 2;
            const cy1 = p.from.y;
            const cx2 = p.from.x + dx / 2;
            const cy2 = p.to.y;
            
            const d = `M ${p.from.x} ${p.from.y} C ${cx1} ${cy1}, ${cx2} ${cy2}, ${p.to.x} ${p.to.y}`;
            path.setAttribute("d", d);
            
            if (p.type === "active") {
                path.setAttribute("class", "link-path active-path");
            } else if (p.type === "escalation") {
                path.setAttribute("class", "link-path escalation-path");
            } else if (p.type === "inactive") {
                path.setAttribute("class", "link-path");
                path.style.stroke = "rgba(255, 255, 255, 0.03)";
            } else {
                path.setAttribute("class", "link-path");
            }
            
            svgLayer.appendChild(path);
        });
    }, 100);
}

// 8. Terraform Workspace Tab
function setupTerraformWorkspace() {
    const codeView = document.getElementById("tf-code-content");
    const terminal = document.getElementById("tf-terminal-output");
    const applyBtn = document.getElementById("btn-tf-apply");
    const resetBtn = document.getElementById("btn-tf-reset");
    const tfTabs = document.querySelectorAll(".tf-tab");
    
    // Set initial file view
    renderTfCode();
    
    tfTabs.forEach(tab => {
        tab.addEventListener("click", () => {
            tfTabs.forEach(t => t.classList.remove("active"));
            tab.classList.add("active");
            state.currentTfFile = tab.getAttribute("data-file");
            renderTfCode();
        });
    });
    
    applyBtn.addEventListener("click", () => {
        if (state.isTfRunning) return;
        state.isTfRunning = true;
        applyBtn.disabled = true;
        resetBtn.disabled = true;
        
        terminal.innerHTML = "";
        printTfLog("<span class='text-info'>$ terraform init</span>");
        
        setTimeout(() => {
            printTfLog("Initializing modules...");
            printTfLog("Initializing provider plugins...");
            printTfLog("- Finding hashicorp/aws versions matching \"~> 5.38\"...");
            printTfLog("- Installing hashicorp/aws v5.38.0...");
            printTfLog("Terraform has been successfully initialized!");
            printTfLog("<br><span class='text-info'>$ terraform apply --auto-approve</span>");
        }, 1000);
        
        setTimeout(() => {
            printTfLog("aws_iam_policy.devops_assume_policy: Refreshing state... [id=arn:aws:iam::123456789012:policy/DevOps-AssumeRole-Policy]");
            printTfLog("aws_s3_bucket.customer_data: Refreshing state... [id=production-customer-data]");
            printTfLog("aws_security_group.web_traffic: Refreshing state... [id=sg-0219db8a29]");
            printTfLog("Terraform will perform the following actions:");
            printTfLog("<span class='text-warning'>~ aws_iam_policy.devops_assume_policy will be updated in-place</span>");
            printTfLog("<span class='text-warning'>~ aws_security_group.web_traffic will be updated in-place</span>");
            printTfLog("<span class='text-success'>+ aws_s3_bucket_public_access_block.block_public will be created</span>");
            printTfLog("<span class='text-success'>+ aws_s3_bucket_server_side_encryption_configuration.customer_kms will be created</span>");
            printTfLog("<br>Plan: 2 to add, 2 to change, 0 to destroy.");
        }, 2200);
        
        setTimeout(() => {
            printTfLog("aws_iam_policy.devops_assume_policy: Modifying... [id=arn:aws:iam::123456789012:policy/DevOps-AssumeRole-Policy]");
            printTfLog("aws_security_group.web_traffic: Modifying... [id=sg-0219db8a29]");
            printTfLog("aws_s3_bucket_public_access_block.block_public: Creating...");
            printTfLog("aws_s3_bucket_server_side_encryption_configuration.customer_kms: Creating...");
            printTfLog("aws_iam_policy.devops_assume_policy: Modifications complete after 2s");
            printTfLog("aws_security_group.web_traffic: Modifications complete after 2s");
            printTfLog("aws_s3_bucket_public_access_block.block_public: Creation complete after 3s");
            printTfLog("aws_s3_bucket_server_side_encryption_configuration.customer_kms: Creation complete after 3s");
            printTfLog("<br><span class='text-success' style='font-weight:700;'>Apply complete! Resources: 2 added, 2 changed, 0 destroyed.</span>");
            printTfLog("<br><span style='color:var(--accent-primary); font-weight:700;'>[SUCCESS] INFRASTRUCTURE COMPLIANT WITH CIS STANDARDS.</span>");
            
            // Modify state
            state.posture = "SECURE";
            state.score = 98;
            state.activeVulnerabilities = 0;
            state.assets[0].exposure = "COMPLIANT";
            state.assets[0].status = "Private (Protected)";
            state.assets[1].exposure = "COMPLIANT";
            state.assets[1].status = "Encrypted (AES-256)";
            state.assets[2].exposure = "COMPLIANT";
            state.assets[2].status = "Restricted Port 22";
            state.assets[3].exposure = "COMPLIANT";
            state.assets[3].status = "Least Privilege Policy";
            state.assets[4].exposure = "COMPLIANT";
            state.assets[4].status = "MFA Enforced";
            state.alerts = [];
            
            // Refresh visuals
            renderDashboard();
            renderAssetTable("all");
            drawIAMGraph();
            renderTfCode();
            renderComplianceDocument();
            
            state.isTfRunning = false;
            applyBtn.disabled = true;
            resetBtn.disabled = false;
        }, 4500);
    });
    
    resetBtn.addEventListener("click", () => {
        // Reset state back to unsecure
        state.posture = "WARNING";
        state.score = 68;
        state.activeVulnerabilities = 4;
        
        state.assets[0].exposure = "CRITICAL";
        state.assets[0].status = "Publicly Exposed";
        state.assets[1].exposure = "HIGH";
        state.assets[1].status = "No Encryption";
        state.assets[2].exposure = "HIGH";
        state.assets[2].status = "SSH Port 22 Open to 0.0.0.0/0";
        state.assets[3].exposure = "CRITICAL";
        state.assets[3].status = "Wildcard Admin Escalation Risk";
        state.assets[4].exposure = "MEDIUM";
        state.assets[4].status = "MFA Disabled";
        
        state.alerts = [
            { id: "alt-01", severity: "critical", title: "Publicly Accessible S3 Bucket", desc: "Bucket s3://production-customer-data has public ACLs enabled allowing anonymous read access.", service: "S3", time: "1 min ago" },
            { id: "alt-02", severity: "critical", title: "IAM Privilege Escalation Path", desc: "Policy DevOps-AssumeRole-Policy permits iam:CreatePolicyVersion with '*' resources, risking Root takeover.", service: "IAM", time: "2 mins ago" },
            { id: "alt-03", severity: "warning", title: "Exposed Administrative Interface", desc: "Security Group sg-0219db8a29 permits inbound SSH traffic (Port 22) from all IPs (0.0.0.0/0).", service: "EC2", time: "5 mins ago" },
            { id: "alt-04", severity: "warning", title: "Root Account MFA Disabled", desc: "AWS Account Root user does not have Multi-Factor Authentication enabled.", service: "IAM", time: "10 mins ago" }
        ];
        
        renderDashboard();
        renderAssetTable("all");
        drawIAMGraph();
        renderTfCode();
        renderComplianceDocument();
        
        terminal.innerHTML = `
            <div class="tf-input-line">terraform --version</div>
            <div>Terraform v1.7.3<br>on darwin_arm64<br>+ provider registry.terraform.io/hashicorp/aws v5.38.0</div>
            <br>
            <div>Workspace state reset. Assets are compromised. Ready to apply remediating Terraform configuration.</div>
        `;
        
        applyBtn.disabled = false;
        resetBtn.disabled = true;
    });
}

function renderTfCode() {
    const codeView = document.getElementById("tf-code-content");
    const collection = state.posture === "WARNING" ? tfTemplates.unsecured : tfTemplates.secured;
    codeView.textContent = collection[state.currentTfFile];
}

function printTfLog(text) {
    const terminal = document.getElementById("tf-terminal-output");
    const div = document.createElement("div");
    div.innerHTML = text;
    terminal.appendChild(div);
    terminal.scrollTop = terminal.scrollHeight;
}

// 9. DevSecOps Tab Logic
function setupDevSecOpsPipeline() {
    const pipeBtn = document.getElementById("btn-run-pipeline");
    const terminal = document.getElementById("trivy-terminal");
    
    pipeBtn.addEventListener("click", () => {
        if (state.isPipelineRunning) return;
        state.isPipelineRunning = true;
        pipeBtn.disabled = true;
        
        // Reset pipeline steps visual states
        for (let i = 1; i <= 4; i++) {
            const step = document.getElementById(`pipe-step-${i}`);
            step.className = "pipeline-step active";
            document.getElementById(`pipe-status-${i}`).textContent = "Queued...";
        }
        
        terminal.innerHTML = "<span class='text-info'>$ trivy image cloud-monitoring-script:latest</span>";
        
        // Step 1: Docker scan
        setTimeout(() => {
            document.getElementById("pipe-status-1").textContent = "Auditing container...";
            printTrivy("2026-05-27T10:22:04.102Z  INFO  Vulnerability database loaded.");
            printTrivy("2026-05-27T10:22:05.518Z  INFO  Detecting OS vulnerabilities...");
            printTrivy("alpine 3.19.1 (musl 1.2.4-r8)");
            printTrivy("Total CVEs found: 1");
            printTrivy("<span class='text-warning'>HIGH: CVE-2024-22667 (openssl-dev: memory leakage in SSL handshake)</span>");
            printTrivy("Remediation: Upgrade Alpine Base image tag to alpine:3.19.2");
            
            document.getElementById("pipe-status-1").textContent = "Warning (1 Vulnerability)";
            document.getElementById("pipe-step-1").className = "pipeline-step failed";
        }, 1000);
        
        // Step 2: IaC Check
        setTimeout(() => {
            document.getElementById("pipe-step-2").className = "pipeline-step active";
            document.getElementById("pipe-status-2").textContent = "Validating tfvars...";
            printTrivy("<span class='text-info'><br>$ tfsec .</span>");
            
            if (state.posture === "WARNING") {
                printTrivy("<span class='text-danger'>CRITICAL: S3 Public Access Allowed in s3_buckets.tf</span>");
                printTrivy("<span class='text-warning'>WARNING: Open SSH port 22 in security_groups.tf</span>");
                document.getElementById("pipe-status-2").textContent = "Check Failed (2 Issues)";
                document.getElementById("pipe-step-2").className = "pipeline-step failed";
            } else {
                printTrivy("<span class='text-success'>SUCCESS: 0 IaC vulnerabilities flagged.</span>");
                document.getElementById("pipe-status-2").textContent = "Compliance Passed";
                document.getElementById("pipe-step-2").className = "pipeline-step success";
            }
        }, 2500);
        
        // Step 3: IAM Access Policy Check
        setTimeout(() => {
            document.getElementById("pipe-status-3").textContent = "Parsing trust policies...";
            printTrivy("<span class='text-info'><br>$ python3 check_least_privilege.py</span>");
            
            if (state.posture === "WARNING") {
                printTrivy("<span class='text-danger'>CRITICAL: DevOps-AssumeRole-Policy grants wildcards '*' on admin capabilities. Privilege escalation risk detected!</span>");
                document.getElementById("pipe-status-3").textContent = "Failed Risk Check";
                document.getElementById("pipe-step-3").className = "pipeline-step failed";
            } else {
                printTrivy("<span class='text-success'>SUCCESS: Policy matches project boundary context.</span>");
                document.getElementById("pipe-status-3").textContent = "Least Privilege Approved";
                document.getElementById("pipe-step-3").className = "pipeline-step success";
            }
        }, 4000);
        
        // Step 4: Secure Provisioning
        setTimeout(() => {
            document.getElementById("pipe-status-4").textContent = "Deploying updates...";
            printTrivy("<span class='text-info'><br>$ docker-compose up -d --build</span>");
            
            if (state.posture === "WARNING") {
                printTrivy("<span class='text-warning'>Warning: Deployment finalized, but host remains non-compliant.</span>");
                document.getElementById("pipe-status-4").textContent = "Completed (Non-Compliant)";
                document.getElementById("pipe-step-4").className = "pipeline-step failed";
            } else {
                printTrivy("<span class='text-success'>SUCCESS: Enforced production configuration successfully deployed.</span>");
                document.getElementById("pipe-status-4").textContent = "Deployed Securely";
                document.getElementById("pipe-step-4").className = "pipeline-step success";
            }
            
            state.isPipelineRunning = false;
            pipeBtn.disabled = false;
        }, 5500);
    });
}

function printTrivy(text) {
    const term = document.getElementById("trivy-terminal");
    const div = document.createElement("div");
    div.innerHTML = text;
    term.appendChild(div);
    term.scrollTop = term.scrollHeight;
}

// 10. Compliance Audit Panel & Reports Tab
function setupComplianceTab() {
    const items = document.querySelectorAll(".framework-item");
    items.forEach(item => {
        item.addEventListener("click", () => {
            items.forEach(i => i.classList.remove("active"));
            item.classList.add("active");
            state.activeFramework = item.getAttribute("data-framework");
            renderComplianceDocument();
        });
    });
    
    document.getElementById("btn-print-report").addEventListener("click", () => {
        window.print();
    });
    
    renderComplianceDocument();
}

function renderComplianceDocument() {
    const reportArea = document.getElementById("compliance-report-view");
    const bigScore = document.getElementById("comp-score-big");
    const scoreTitle = document.querySelector(".compliance-score-title");
    const scoreMsg = document.getElementById("comp-score-msg");
    
    // Dynamic Framework Scores
    const scores = state.posture === "WARNING" ? 
        { cis: 60, soc2: 72, hipaa: 75, grade: "C", color: "var(--color-warning)", text: "Fails CIS AWS Benchmark v1.4" } : 
        { cis: 98, soc2: 96, hipaa: 98, grade: "A", color: "var(--color-success)", text: "Passes All Framework Standards" };
        
    document.getElementById("grade-cis").textContent = `${scores.cis}%`;
    document.getElementById("grade-soc2").textContent = `${scores.soc2}%`;
    document.getElementById("grade-hipaa").textContent = `${scores.hipaa}%`;
    
    bigScore.textContent = `${state.score}%`;
    bigScore.style.color = scores.color;
    scoreTitle.textContent = `COMPLIANCE GRADE ${scores.grade}`;
    
    if (state.posture === "WARNING") {
        scoreMsg.className = "trend-negative";
        scoreMsg.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> ${scores.text}`;
    } else {
        scoreMsg.className = "trend-positive";
        scoreMsg.innerHTML = `<i class="fa-solid fa-circle-check"></i> ${scores.text}`;
    }
    
    const isWarn = state.posture === "WARNING";
    
    let content = "";
    
    if (state.activeFramework === "cis") {
        content = `
            <div class="report-header">
                <div class="report-title-main">CIS AWS Foundations Benchmark Assessment</div>
                <div class="report-meta-grid">
                    <div><strong>Target:</strong> AWS Account (123456789012)</div>
                    <div><strong>Date Generated:</strong> 2026-05-27 10:19:55</div>
                    <div><strong>Assessment Agent:</strong> CloudWatchDog Core</div>
                </div>
            </div>
            
            <div class="report-section">
                <h3>1. Identity and Access Management (IAM)</h3>
                <p>Ensures that IAM configurations conform to security best-practices of least-privilege control boundaries.</p>
                <table class="report-table">
                    <thead>
                        <tr>
                            <th>Control ID</th>
                            <th>CIS Requirement Description</th>
                            <th>Severity</th>
                            <th>Audit Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>1.4</td>
                            <td>Ensure MFA is enabled for all IAM users with console passwords</td>
                            <td>High</td>
                            <td><span class="alert-badge ${isWarn ? 'warning' : 'info'}" style="background-color: ${isWarn ? 'var(--color-warning-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-warning)' : 'var(--color-success)'};">${isWarn ? 'FAIL' : 'PASS'}</span></td>
                        </tr>
                        <tr>
                            <td>1.16</td>
                            <td>Ensure IAM policies do not allow broad wildcard Admin rights</td>
                            <td>Critical</td>
                            <td><span class="alert-badge ${isWarn ? 'critical' : 'info'}" style="background-color: ${isWarn ? 'var(--color-error-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-error)' : 'var(--color-success)'};">${isWarn ? 'FAIL' : 'PASS'}</span></td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <div class="report-section">
                <h3>2. Logging & CloudTrail Auditing</h3>
                <p>Audits CloudTrail trace logs configuration for threat profiling.</p>
                <table class="report-table">
                    <thead>
                        <tr>
                            <th>Control ID</th>
                            <th>Requirement Description</th>
                            <th>Severity</th>
                            <th>Audit Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>2.1</td>
                            <td>Ensure CloudTrail is enabled in all regions</td>
                            <td>Medium</td>
                            <td><span class="alert-badge info" style="background-color: var(--color-success-bg); color: var(--color-success);">PASS</span></td>
                        </tr>
                        <tr>
                            <td>2.4</td>
                            <td>Ensure CloudTrail log buckets are encrypted at rest</td>
                            <td>High</td>
                            <td><span class="alert-badge ${isWarn ? 'warning' : 'info'}" style="background-color: ${isWarn ? 'var(--color-warning-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-warning)' : 'var(--color-success)'};">${isWarn ? 'FAIL' : 'PASS'}</span></td>
                        </tr>
                    </tbody>
                </table>
            </div>
        `;
    } else if (state.activeFramework === "soc2") {
        content = `
            <div class="report-header">
                <div class="report-title-main">SOC 2 Type II Security Compliance Audit</div>
                <div class="report-meta-grid">
                    <div><strong>Target:</strong> Production Infrastructure</div>
                    <div><strong>Framework Focus:</strong> Security & Confidentiality Trust Services</div>
                    <div><strong>Audit System:</strong> Auto-remediation Scanner</div>
                </div>
            </div>
            
            <div class="report-section">
                <h3>CC6.1 - Logical Access Control & Network Defense</h3>
                <p>Restricts access to system components to authorized identities and prevents malicious ingress pathways.</p>
                <table class="report-table">
                    <thead>
                        <tr>
                            <th>CC Ref</th>
                            <th>Audit Objective</th>
                            <th>Findings Details</th>
                            <th>Evaluation</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>CC6.1.1</td>
                            <td>Logical protection of ports and protocols</td>
                            <td>${isWarn ? 'Ingress Port 22 exposed to 0.0.0.0/0 on sg-0219db8a29' : 'Bastion access restricted to trusted subnets only'}</td>
                            <td><span class="alert-badge ${isWarn ? 'critical' : 'info'}" style="background-color: ${isWarn ? 'var(--color-error-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-error)' : 'var(--color-success)'};">${isWarn ? 'NON-COMPLIANT' : 'COMPLIANT'}</span></td>
                        </tr>
                        <tr>
                            <td>CC6.1.2</td>
                            <td>Least Privilege IAM User Assignments</td>
                            <td>${isWarn ? 'Privilege escalation policies bound to dev-user-01' : 'Least privilege role checks confirmed'}</td>
                            <td><span class="alert-badge ${isWarn ? 'critical' : 'info'}" style="background-color: ${isWarn ? 'var(--color-error-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-error)' : 'var(--color-success)'};">${isWarn ? 'NON-COMPLIANT' : 'COMPLIANT'}</span></td>
                        </tr>
                    </tbody>
                </table>
            </div>
        `;
    } else {
        content = `
            <div class="report-header">
                <div class="report-title-main">HIPAA Security Rule Audit Assessment</div>
                <div class="report-meta-grid">
                    <div><strong>Security Rule:</strong> Administrative & Technical Safeguards</div>
                    <div><strong>Status:</strong> Active Platform Verification</div>
                    <div><strong>Target:</strong> S3 Storage & Logging Controls</div>
                </div>
            </div>
            
            <div class="report-section">
                <h3>164.312 Technical Safeguards - Access Control & Encryption</h3>
                <table class="report-table">
                    <thead>
                        <tr>
                            <th>HIPAA Ref</th>
                            <th>Requirement</th>
                            <th>Audit Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>164.312(a)(1)</td>
                            <td>Access Control (Unique User Identification & MFA authorization)</td>
                            <td><span class="alert-badge ${isWarn ? 'warning' : 'info'}" style="background-color: ${isWarn ? 'var(--color-warning-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-warning)' : 'var(--color-success)'};">${isWarn ? 'WARNING' : 'SECURE'}</span></td>
                        </tr>
                        <tr>
                            <td>164.312(c)(1)</td>
                            <td>Transmission Security (Encrypted Storage & Public Block Blocks)</td>
                            <td><span class="alert-badge ${isWarn ? 'critical' : 'info'}" style="background-color: ${isWarn ? 'var(--color-error-bg)' : 'var(--color-success-bg)'}; color: ${isWarn ? 'var(--color-error)' : 'var(--color-success)'};">${isWarn ? 'COMPROMISED' : 'SECURE'}</span></td>
                        </tr>
                    </tbody>
                </table>
            </div>
        `;
    }
    
    reportArea.innerHTML = content;
}
