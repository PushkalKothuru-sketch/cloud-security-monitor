# CloudWatchDog: Cloud Security Monitoring & Misconfiguration Detection Platform

An interactive, premium-designed Security Operations (SecOps) simulation dashboard that monitors cloud environments, detects misconfigurations, analyzes privilege escalation paths, and models Terraform-based auto-remediations.

---

## 🚀 Key Features

1. **Security Posture Dashboard**:
   - Live stream of mock **AWS CloudTrail audit logs** detailing API actions and compliance warnings.
   - Dynamic posture score metrics tracking CIS compliance severity profiles.
   
2. **Resource Configuration Scanner**:
   - Simulated scanning dial checks configuration status for S3 bucket access, EC2 ingress ports, and MFA controls.
   - Filter inventory tables by risk level (All, Exposed, Secure) with remediation advice alerts.

3. **IAM & Privilege Escalation Graph**:
   - Interactive SVG node graph mapping logical relationships between IAM users, policies, roles, and administrative rights.
   - Real-time highlight of critical privilege takeover vectors (such as `iam:CreatePolicyVersion` on `*` resources).
   - Live **IAM Policy Validator** allowing users to select preset JSON profiles or paste custom policies for access checks.

4. **Terraform Workspace**:
   - File editor displaying infrastructure code configurations (`iam.tf`, `s3_buckets.tf`, `security_groups.tf`).
   - Terminal runner simulating automated `terraform apply` which provisions encryption, restricts SSH ingress, and drops wildcard privileges.

5. **DevSecOps Pipeline**:
   - Models continuous delivery check stages: Docker Container Registry Vulnerability Audit (Trivy), TFSec static checks, and IAM access boundary checks.

6. **Compliance Reports**:
   - Generates assessment scores mapping to **CIS AWS Foundations**, **SOC 2 Type II**, and **HIPAA** compliance benchmarks.

---

## 🛠️ Technology Stack
* **Frontend**: HTML5, Vanilla CSS3 (with Glassmorphic interfaces & Keyframe animations), ES6+ JavaScript.
* **Icons & Fonts**: Font Awesome CDN, Google Fonts (Outfit & Fira Code).

---

## ⚙️ Running Locally

1. **Clone the repository**:
   ```bash
   git clone https://github.com/PushkalKothuru-sketch/cloud-security-monitor.git
   cd cloud-security-monitor
   ```

2. **Start a local HTTP server**:
   You can run any local server. For example, using Python 3:
   ```bash
   python3 -m http.server 8080
   ```

3. **Access the application**:
   Open your web browser and navigate to:
   **[http://localhost:8080](http://localhost:8080)**
