# SecretarIA v0 — capstone CMP-5006E. Vulnerable a propósito: solo para el sandbox del curso.
FROM python:3.12-slim

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY data ./data

# Usuario sin privilegios, igual que labs/vuln-llm. var/ es un volumen: datos, claves y buzón
# quedan fuera de la imagen (la clave de sesión nunca se hornea en la imagen; fila 7).
RUN useradd --create-home --uid 10001 appuser && mkdir -p /srv/var && chown appuser /srv/var
USER appuser

ENV SECRETARIA_VAR=/srv/var \
    OLLAMA_URL=http://host.docker.internal:11434
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
