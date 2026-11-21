package appsec.terraform_test

import rego.v1

import data.appsec.terraform

# Entrada DENEGADA: SSH abierto a Internet
input_ssh_abierto := {"resources": [{
	"type": "aws_security_group",
	"name": "api",
	"config": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
}]}

# Entrada PERMITIDA: SSH solo desde la red de administración
input_ssh_restringido := {"resources": [{
	"type": "aws_security_group",
	"name": "api",
	"config": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.10.0/24"]}]},
}]}

input_acl_publica := {"resources": [{
	"type": "aws_s3_bucket_acl",
	"name": "evidencias",
	"config": {"acl": "public-read"},
}]}

input_acl_privada := {"resources": [{
	"type": "aws_s3_bucket_acl",
	"name": "evidencias",
	"config": {"acl": "private"},
}]}

test_ssh_abierto_es_denegado if {
	count(terraform.deny) == 1 with input as input_ssh_abierto
}

test_ssh_restringido_es_permitido if {
	count(terraform.deny) == 0 with input as input_ssh_restringido
}

test_acl_publica_es_denegada if {
	count(terraform.deny) == 1 with input as input_acl_publica
}

test_acl_privada_es_permitida if {
	count(terraform.deny) == 0 with input as input_acl_privada
}
