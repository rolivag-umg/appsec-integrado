package appsec.terraform

import rego.v1

# Política de laboratorio: rechaza configuraciones inseguras concretas.
# Entrada: JSON normalizado por scripts/tf_to_json.py  ->  {"resources": [{type, name, config}]}

# Regla 1: ningún security group puede abrir SSH (puerto 22) a todo Internet.
deny contains msg if {
	some r in input.resources
	r.type == "aws_security_group"
	some ing in r.config.ingress
	"0.0.0.0/0" in ing.cidr_blocks
	ing.from_port <= 22
	ing.to_port >= 22
	msg := sprintf("%s.%s: SSH (22) abierto a 0.0.0.0/0", [r.type, r.name])
}

# Regla 2: ningún bucket S3 puede tener una ACL pública.
public_acls := {"public-read", "public-read-write", "authenticated-read"}

deny contains msg if {
	some r in input.resources
	r.type == "aws_s3_bucket_acl"
	r.config.acl in public_acls
	msg := sprintf("%s.%s: ACL publica '%s'", [r.type, r.name, r.config.acl])
}
