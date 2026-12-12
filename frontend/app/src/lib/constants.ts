import type { Severity } from "../types";

export const SEV_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export const SEV_COLORS: Record<Severity, string> = {
  CRITICAL: "#e5484d",
  HIGH: "#e07c24",
  MEDIUM: "#ca9a1c",
  LOW: "#4b83d6",
  INFO: "#85858b",
};

export const SEV_BG_CLASS: Record<Severity, string> = {
  CRITICAL: "bg-[#e5484d]/10 text-[#dc2626] dark:text-[#f26d71] border-[#e5484d]/25",
  HIGH: "bg-[#e07c24]/10 text-[#c26313] dark:text-[#eba059] border-[#e07c24]/25",
  MEDIUM: "bg-[#ca9a1c]/10 text-[#9a720c] dark:text-[#dfb84e] border-[#ca9a1c]/25",
  LOW: "bg-[#4b83d6]/10 text-[#2563eb] dark:text-[#7aa5e8] border-[#4b83d6]/25",
  INFO: "bg-[#85858b]/10 text-[#525252] dark:text-[#a1a1a6] border-[#85858b]/20",
};

export const SEV_SOLID_CLASS: Record<Severity, string> = {
  CRITICAL: "bg-[#e5484d] text-white",
  HIGH: "bg-[#e07c24] text-white",
  MEDIUM: "bg-[#ca9a1c] text-[#141415]",
  LOW: "bg-[#4b83d6] text-white",
  INFO: "bg-[#525252] text-white",
};

export const DOMAIN_ORDER = [
  "Initial Access",
  "Credential Access",
  "Privilege Escalation",
  "Defense Evasion",
  "Lateral Movement",
  "Data Exfiltration",
  "Impact & Persistence",
];

export const PHASE_COLORS: Record<string, string> = {
  "Initial Access": "#e5484d",
  "Credential Access": "#e07c24",
  "Privilege Escalation": "#d15a4a",
  "Defense Evasion": "#8e7cc3",
  "Lateral Movement": "#ca9a1c",
  "Data Exfiltration": "#4cc38a",
  "Impact & Persistence": "#85858b",
  Other: "#85858b",
};

export const MITRE: Record<string, string> = {
  "Initial Access": "TA0001",
  "Credential Access": "TA0006",
  "Privilege Escalation": "TA0004",
  "Defense Evasion": "TA0005",
  "Lateral Movement": "TA0008",
  "Data Exfiltration": "TA0010",
  "Impact & Persistence": "TA0040",
};

export const MAIN_CHAIN: [string, string][] = [
  ["Initial Access", "Credential Access"],
  ["Credential Access", "Privilege Escalation"],
  ["Privilege Escalation", "Defense Evasion"],
  ["Defense Evasion", "Lateral Movement"],
  ["Lateral Movement", "Data Exfiltration"],
  ["Data Exfiltration", "Impact & Persistence"],
];

export const CROSS_PATHS: [string, string][] = [
  ["Initial Access", "Privilege Escalation"],
  ["Credential Access", "Defense Evasion"],
  ["Privilege Escalation", "Data Exfiltration"],
];

export const DOMAIN_CHECKS: Record<string, string[]> = {
  "Initial Access": [
    "Unrestricted SSH Access", "Unrestricted RDP Access", "Unrestricted FTP Access",
    "Unrestricted HTTP Access", "Unrestricted HTTPS Access",
    "Unrestricted MSSQL Database Access",
    "Unrestricted Inbound Traffic on Remote Server Administration Ports",
    "Unrestricted Security Group Ingress on Uncommon Ports",
    "Unrestricted Network ACL Inbound Traffic", "Instances With Public IP Address",
    "Internet Facing ELBv2 Load Balancers", "ELBv2 ALB Security Policy",
    "ELBv2 NLB Listener Security",
    "Enable HTTP to HTTPS Redirect for Application Load Balancers",
    "Buckets With Incomplete Public Access Block",
    "Buckets With Public s3:ListBucket", "Buckets With Wildcard Principal in Policy",
  ],
  "Credential Access": [
    "Weak IAM Password Policy", "IAM Password Policy Not Set", "Unused IAM User",
    "Secrets Not Using a Customer-Managed Key",
    "CMKs Without Automatic Rotation Enabled",
    "EC2 Serial Console Access Enabled", "Instances With IMDSv1 Enabled",
    "Key Pairs Not Associated With Any Running Instance",
  ],
  "Privilege Escalation": [
    "Users With Administrator/PowerUser Policy Attached",
    "Users Inheriting Admin Access Via Group Membership",
    "Groups With Administrator/PowerUser Policy Attached",
    "Overprivileged Inline Role Policies",
    "Policies With Potential Privilege-Escalation Combo",
    "Roles Without Permission Boundary",
    "Key Policies With Wildcard Principal",
  ],
  "Defense Evasion": [
    "Trails Not Actively Logging", "Trails Without SSE-KMS Encryption",
    "CloudTrail Data Events", "CloudTrail Lookup Failed",
    "ELBv2 Access Log", "Buckets Without Access Logging",
    "Security Group Excessive Counts",
    "Security Group Name Prefixed With 'launch-wizard'",
  ],
  "Lateral Movement": [
    "Unrestricted Network ACL Outbound Traffic", "VPC Endpoint Exposed",
    "Buckets Without VPC Endpoint Restriction",
    "Stopped Instances With Stale Role (>90d)",
    "ELBv2 Minimum Number of EC2 Target Instances",
  ],
  "Data Exfiltration": [
    "AMIs Shared With External Accounts", "EBS Snapshots Shared Externally",
    "Unencrypted EBS Volumes", "RDS Master Username",
    "S3 Bucket MFA Delete Enabled", "Buckets Without Versioning Enabled",
    "Buckets With Replication Configured",
    "S3 Object Lock", "RDS Default Port", "RDS Auto Minor Version Upgrade",
  ],
  "Impact & Persistence": [
    "EC2 Instance Termination Protection",
    "ELBv2 Elastic Load Balancing Deletion Protection",
    "Instance Deletion Protection", "EC2 Instance Too Old",
    "EBS Volumes Attached To Stopped EC2 Instances",
    "Unused Elastic Network Interfaces", "EC2 Instance Detailed Monitoring",
    "Lambda Using Supported Runtime Environment",
    "No SNS Topics Found", "No SQS Queues Found",
  ],
};

export const SERVICE_MAP: { re: RegExp; name: string; icon: string; h: number }[] = [
  { re: /s3|bucket|object lock/i, name: "S3", icon: "s3", h: 40 },
  { re: /elb|load balancer|target group|target instance|deletion protection|http to https|https redirect|access log|nlb|alb/i, name: "ELB", icon: "elb", h: 38 },
  { re: /network acl|acl-|vpc|eni-|network interface|subnet|endpoint/i, name: "Network", icon: "vpc", h: 34 },
  { re: /rdp|ssh|mssql|ftp|unrestricted (inbound|http|https)|ports?$|security group|sg-|launch-wizard|remote server administration|uncommon ports/i, name: "Security", icon: "sg", h: 36 },
  { re: /cloudtrail|trail/i, name: "CloudTrail", icon: "trail", h: 32 },
  { re: /rds|postgres|mysql|maria|aurora|database/i, name: "RDS", icon: "rds", h: 38 },
  { re: /ebs|snapshot|snap-|ami-|volume/i, name: "EBS", icon: "ebs", h: 32 },
  { re: /ec2|instance|imds|key pair|serial console|termination protection|monitoring/i, name: "EC2", icon: "ec2", h: 40 },
  { re: /lambda|function|runtime/i, name: "Lambda", icon: "ec2", h: 32 },
  { re: /iam|policy|permission boundary|password policy|administrator|poweruser|privilege|admin access|password|role|group|user/i, name: "IAM", icon: "iam", h: 34 },
  { re: /secret/i, name: "Secrets", icon: "secrets", h: 30 },
  { re: /kms|cmk|customer-managed key|key rotation|sse-kms|key polic/i, name: "KMS", icon: "kms", h: 30 },
  { re: /sns topic/i, name: "SNS", icon: "sns", h: 28 },
  { re: /sqs queue/i, name: "SQS", icon: "sqs", h: 28 },
];

export function classifyService(check: string, resource = "") {
  const s = `${check || ""} ${resource || ""}`;
  for (const m of SERVICE_MAP) {
    if (m.re.test(s)) return { name: m.name, icon: m.icon, h: m.h };
  }
  return { name: "Account", icon: "", h: 26 };
}

export const QSEED: { n: string; q: string }[] = [
  { n: "Critical entries", q: "sev:critical" },
  { n: "Crit+High entry phases", q: '(sev:critical OR sev:high) AND (dom:"initial access" OR dom:"privilege escalation")' },
  { n: "Public data exposure", q: "res:bucket OR txt:public OR txt:wildcard" },
  { n: "IAM escalation surface", q: "svc:iam NOT txt:unused" },
  { n: "Cred theft primitives", q: 'check:imdsv1 OR check:serial OR check:"password policy" OR check:"key pair"' },
  { n: "Logging blind spots", q: "svc:cloudtrail OR check:logging OR check:trail" },
  { n: "Unencrypted data at rest", q: "check:unencrypted OR check:snapshot OR check:ami" },
  { n: "Permission gaps only", q: "kind:gap" },
];

export const EXPLOIT_TIPS: { re: RegExp; cat: string; steps: string[] }[] = [
  { re: /ssh/i, cat: "SSH", steps: ["nmap -p22 <target> --script ssh2-enum-algos,ssh-hostkey", "Read the SSH banner and fingerprint the distro/version for known CVEs", "Attempt weak creds: hydra -l <user> -P /usr/share/wordlists/rockyou.txt ssh://<target>", "If key auth: grep findings for leaked .pem keys, then ssh -i leaked.pem <user>@<target>", "After shell: sudo -l / env to map a privilege path"] },
  { re: /rdp/i, cat: "RDP", steps: ["nmap -p3389 <target> --script rdp-sec-check", "Connect with xfreerdp /v:<target> /u:<user> /p:<pass> /cert:ignore", "Spray via crowbar -b rdp -u users.txt -C passes.txt -s <target>/32", "Interactive desktop -> run whoami, query user, capture credentials"] },
  { re: /ftp/i, cat: "FTP", steps: ["nmap -p21 <target> --script ftp-anon", "Try anonymous login: lftp -u anonymous,anonymous <target>", "Download sensitive files; test write/upload for a foothold"] },
  { re: /mssql/i, cat: "MSSQL", steps: ["nmap -p1433 <target> --script ms-sql-info --script-args mssql.instance-port=1433", "Try weak/SA creds with impacket-mssqlclient <host> -windows-auth", "If xp_cmdshell enabled, run: EXEC xp_cmdshell 'whoami'"] },
  { re: /public access block|public s3:listbucket|wildcard principal|public s3:/i, cat: "S3 exposure", steps: ["aws s3 ls --no-sign-request", "aws s3 ls s3://<bucket>/ --no-sign-request --recursive", "aws s3 sync s3://<bucket>/ ./dump --no-sign-request", "Review bucket policy for wildcard principals / condition-key bypass"] },
  { re: /mfa delete|versioning|object lock/i, cat: "S3 resilience", steps: ["aws s3api list-bucket-versioning --bucket <bucket>", "If MFA delete / versioning / Object Lock missing, destructive ops succeed", "aws s3api delete-object --bucket <bucket> --key <key>"] },
  { re: /imdsv1/i, cat: "IMDS", steps: ["Locate an SSRF / command-injection entry into a running instance", "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>", "Set env with those keys and run aws sts get-caller-identity", "Use the ephemeral role to pivot across IAM/S3/EC2"] },
  { re: /admin|poweruser|privilege|permission boundary|inline role|group membership/i, cat: "IAM escalation", steps: ["aws iam get-account-authorization-details", "Confirm whether identity reaches iam:* / sts:AssumeRole on wildcard resources", "Test privilege escalation primitive and verify with aws sts get-caller-identity"] },
  { re: /password policy/i, cat: "Password policy", steps: ["Weak or unset IAM password policy makes password spraying viable", "Audit console-enabled users and enforce >=14 chars + MFA"] },
  { re: /unused iam user|key pairs/i, cat: "Stale credentials", steps: ["Unused IAM users often hold long-lived valid access keys", "aws iam list-access-keys --user-name <user>", "Rotate and revoke unused credentials immediately"] },
  { re: /cmk|rotation|customer-managed key/i, cat: "Key management", steps: ["aws kms get-key-rotation-status --key-id <key-id>", "Review key policy for external grants; enable annual rotation"] },
  { re: /cloudtrail|data events|access log|logging/i, cat: "Logging/evasion", steps: ["aws cloudtrail get-trail-status --name <trail>", "aws cloudtrail get-event-selectors --trail-name <trail>", "Enable multi-region CloudTrail + S3 data events + SSE-KMS"] },
  { re: /nacl outbound|vpc endpoint|vpc endpoint restriction|stale role|elbv2 minimum/i, cat: "Lateral movement", steps: ["Open outbound NACL allows unmonitored egress for exfiltration", "Restrict VPC endpoint policies and detach stale IAM instance profiles"] },
  { re: /ami|snapshot/i, cat: "Snapshot/shared AMI", steps: ["aws ec2 describe-images --owners <ext-account-id>", "aws ec2 create-volume --snapshot-id snap-<id> --availability-zone <az>", "Remove external sharing permissions from AMIs and EBS snapshots"] },
  { re: /unencrypted ebs|rds master|rds default port|rds auto minor/i, cat: "Data stores", steps: ["Unencrypted EBS exposes snapshots if leaked", "Restrict RDS SG ingress and enable encryption + auto minor upgrades"] },
  { re: /termination protection|deletion protection|instance deletion protection|too old|stopped ec2|unused eni|detailed monitoring|sns|sqs/i, cat: "Impact/persistence", steps: ["Enable termination/deletion protection on critical EC2/ELB/RDS assets", "Configure SNS/SQS alerting pipelines so security events do not go blind"] },
];
