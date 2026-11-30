# Imagen base: python:3.13-slim (Debian slim, oficial, ~45 MB de paquetes de SO).
# Justificación: superficie de ataque menor que la imagen completa, mantenimiento activo y
# compatibilidad con las dependencias fijadas. Para producción se recomienda fijar el digest (@sha256:...).
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Usuario sin privilegios (principio de mínimo privilegio)
RUN apt-get update \
    && apt-get upgrade --yes \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /srv

# Solo lo necesario para ejecutar: dependencias fijadas y el paquete de la aplicación corregida.
# NO se copian vulnerable_lab/, tests/, infra/ ni herramientas de análisis.
COPY requirements.txt .
RUN python -m pip install --upgrade pip \
    && python -m pip install -r requirements.txt \
    && python -m pip uninstall --yes pip setuptools \
    && rm -rf /usr/local/lib/python3.13/ensurepip

COPY app ./app

USER 10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status==200 else 1)"

# El secreto JWT debe inyectarse en tiempo de ejecución (APP_JWT_SECRET); nunca en la imagen.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
