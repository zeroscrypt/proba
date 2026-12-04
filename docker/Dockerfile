# Обычная сборка (нужен интернет). Сборка из заранее скачанных файлов: Dockerfile.vendor.
# Собирайте через ./proba build: базовые образы по digest берутся из docker/images.lock.
ARG BASE
ARG GITLEAKS_IMAGE
ARG OSV_IMAGE

FROM ${GITLEAKS_IMAGE} AS gitleaks
FROM ${OSV_IMAGE} AS osv

FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY docker/requirements.txt /tmp/requirements.txt
# requirements.txt уже содержит все зависимости с хешами. --no-deps нужен из-за overrides.txt:
# иначе pip откажется ставить версию, отличную от той, что требует semgrep.
RUN pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY src /opt/proba
# права из рабочей копии могут быть 600/700, а контейнер работает не от root
RUN chmod -R a+rX /opt/proba
ENV PYTHONPATH=/opt/proba PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
RUN git config --system --add safe.directory '*' \
 && gitleaks version && osv-scanner --version && semgrep --version \
 && ruff --version && bandit --version && python -m proba --version
USER 10001:10001
# проверка запуска без прав root
RUN cd /tmp && python -m proba --version
WORKDIR /tmp
ENTRYPOINT ["python", "-m", "proba"]
