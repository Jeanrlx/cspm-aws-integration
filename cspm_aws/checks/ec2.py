"""Checagens de EC2 e VPC."""

from __future__ import annotations

from . import check, fail, ok, ref

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}


def _ports(proto, lo, hi):
    if str(proto) == "-1":
        return list(ADMIN_PORTS)
    if str(proto) not in ("tcp", "6"):
        return []
    lo = 0 if lo is None else lo
    hi = 65535 if hi is None else hi
    return [p for p in ADMIN_PORTS if lo <= p <= hi]


def _sg_open(sg, ipv6: bool):
    hits = set()
    for perm in sg["ingress"]:
        if ipv6:
            any_src = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
        else:
            any_src = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
        if any_src:
            hits |= set(_ports(perm.get("IpProtocol"), perm.get("FromPort"), perm.get("ToPort")))
    return sorted(hits)


def _sg_check(ctx, ipv6):
    for sg in ctx.r["ec2"]["security_groups"]:
        ports = _sg_open(sg, ipv6)
        label = ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
        yield (fail if ports else ok)(sg["id"], f"{sg['name']}: {label} aberto" if ports else sg["name"])


@check(id="ec2_sg_no_admin_ports_ipv4", service="EC2", severity="critical", requires=("ec2",),
       title="Security groups sem SSH/RDP aberto para 0.0.0.0/0",
       risk="Porta de administração exposta recebe força bruta e exploração o tempo todo.",
       remediation="Restringir a origem a IPs conhecidos ou usar SSM Session Manager.",
       compliance=ref("5.3", "EC2.53"))
def sg_v4(ctx):
    yield from _sg_check(ctx, ipv6=False)


@check(id="ec2_sg_no_admin_ports_ipv6", service="EC2", severity="critical", requires=("ec2",),
       title="Security groups sem SSH/RDP aberto para ::/0",
       risk="Mesma exposição da regra IPv4, pelo IPv6.",
       remediation="Remover a regra ::/0 nas portas 22 e 3389.",
       compliance=ref("5.4", "EC2.54"))
def sg_v6(ctx):
    yield from _sg_check(ctx, ipv6=True)


@check(id="ec2_default_sg_restricts_all", service="EC2", severity="medium", requires=("ec2",),
       title="Security group default não permite tráfego",
       risk="Recurso criado sem SG explícito herda o default; se ele libera tráfego, a exposição é silenciosa.",
       remediation="Remover todas as regras de entrada e saída do SG default.",
       compliance=ref("5.5", "EC2.2"))
def default_sg(ctx):
    for sg in ctx.r["ec2"]["security_groups"]:
        if sg["name"] == "default":
            n = len(sg["ingress"]) + len(sg["egress"])
            yield (fail if n else ok)(sg["id"], f"VPC {sg['vpc_id']}: {n} regra(s)" if n else f"VPC {sg['vpc_id']}")


@check(id="ec2_nacl_no_admin_ports", service="EC2", severity="medium", requires=("ec2",),
       title="Network ACLs sem SSH/RDP liberado para a internet",
       risk="NACL permissiva remove uma camada de defesa antes do security group.",
       remediation="Negar ou restringir 22 e 3389 nas NACLs.",
       compliance=ref("5.2", "EC2.21"))
def nacl(ctx):
    for acl in ctx.r["ec2"]["network_acls"]:
        ports = set()
        for e in acl["entries"]:
            if e.get("Egress") or e.get("RuleAction") != "allow":
                continue
            if e.get("CidrBlock") != "0.0.0.0/0" and e.get("Ipv6CidrBlock") != "::/0":
                continue
            pr = e.get("PortRange") or {}
            ports |= set(_ports(e.get("Protocol"), pr.get("From"), pr.get("To")))
        yield (fail if ports else ok)(acl["id"], f"liberado: {sorted(ports)}" if ports else "")


@check(id="ec2_imdsv2_required", service="EC2", severity="medium", requires=("ec2",),
       title="Instâncias exigem IMDSv2",
       risk="Com IMDSv1, uma falha de SSRF na aplicação permite roubar as credenciais da instância.",
       remediation="Definir HttpTokens=required nas instâncias e no launch template.",
       compliance=ref("5.7", "EC2.8"))
def imdsv2(ctx):
    for i in ctx.r["ec2"]["instances"]:
        good = i["http_tokens"] == "required" or i["http_endpoint"] == "disabled"
        yield (ok if good else fail)(i["id"], i.get("name") or "")


@check(id="ec2_ebs_default_encryption", service="EC2", severity="medium", requires=("ec2",),
       title="Criptografia padrão de EBS ativa",
       risk="Volumes e snapshots novos podem ser criados sem criptografia.",
       remediation="Ativar EBS encryption by default em cada região usada.",
       compliance=ref("5.1.1", "EC2.7"))
def ebs_default(ctx):
    on = ctx.r["ec2"]["ebs_default_encryption"]
    yield (ok if on else fail)("account", "")


@check(id="ec2_vpc_flow_logs", service="EC2", severity="medium", requires=("ec2",),
       title="VPC Flow Logs ativos",
       risk="Sem flow logs, não há registro de tráfego de rede para investigar um incidente.",
       remediation="Criar flow log da VPC (pelo menos tráfego REJECT) para CloudWatch ou S3.",
       compliance=ref("3.7", "EC2.6"))
def flow_logs(ctx):
    active = set(ctx.r["ec2"]["flow_logs_vpcs"])
    for v in ctx.r["ec2"]["vpcs"]:
        yield (ok if v["id"] in active else fail)(v["id"], "VPC default" if v["default"] else "")
