# ⚠️ CONFIGURACIÓN INSEGURA DE LABORATORIO — NO SE APROVISIONA NINGÚN RECURSO REAL.
# Sirve solo para demostrar el hallazgo de Checkov/OPA antes de la corrección.

resource "aws_security_group" "api" {
  name        = "api-sg"
  description = "Security group de laboratorio para la API"

  ingress {
    description = "SSH abierto a todo Internet (INSEGURO)"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "evidencias" {
  bucket = "lab-evidencias-appsec"
}

resource "aws_s3_bucket_acl" "evidencias" {
  bucket = aws_s3_bucket.evidencias.id
  acl    = "public-read"
}
