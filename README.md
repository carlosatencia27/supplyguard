# SupplyGuard

[![CI](https://github.com/carlosatencia27/supplyguard/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/supplyguard/actions/workflows/ci.yml)

**Seguridad de la cadena de suministro para Acme Andina (empresa ficticia):** cada imagen de contenedor lleva un
inventario de lo que contiene (SBOM), va firmada y trae una prueba firmada de cómo se construyó (procedencia). Antes de
desplegar, un *gate* lo verifica todo y explica en qué falló. Complementa a
[SecureFlow](https://github.com/carlosatencia27/secureflow): SecureFlow revisa el **código** antes de unirlo;
SupplyGuard revisa el **artefacto** antes de desplegarlo.

![Panel de SupplyGuard](docs/panel.png)

## El problema

Revisar el código no basta: entre el `git push` y producción hay muchos lugares donde se puede colar algo.

- alguien sube una imagen a mano al registro;
- una etiqueta (`:v1`) se mueve a otra imagen;
- el pipeline construye el código de un fork;
- una dependencia trae una vulnerabilidad crítica, una licencia que la empresa no puede usar o un nombre parecido a un
  paquete popular (*typosquatting*);
- el SBOM dice una cosa y la imagen tiene otra.

## Qué hace

1. **En el pipeline de CI** (laboratorio): construye la imagen, genera el SBOM con **Syft** (CycloneDX) y firma con
   **Cosign** tres cosas: la imagen, el SBOM y la procedencia (formato **SLSA v1**: constructor, repositorio, rama y commit).
2. **Antes de desplegar**: el *gate* (`POST /api/admission`, o el **webhook de admisión de Kubernetes** `/validate`)
   revisa 8 reglas y guarda la decisión con su explicación:

| # | Regla | Qué revisa |
|---|---|---|
| 1 | referencia | repositorio permitido y despliegue por digest (`@sha256:`), nunca por etiqueta |
| 2 | firma | firma Cosign con una llave de confianza |
| 3 | sbom | SBOM firmado **de esa misma imagen** (mismo digest) |
| 4 | procedencia | constructor, repositorio y rama permitidos |
| 5 | sbom_fiel | el gate vuelve a inventariar la imagen con Syft y la compara con el SBOM firmado |
| 6 | vulnerabilidades | ninguna CRITICAL/HIGH con arreglo disponible, salvo excepción vigente |
| 7 | licencias | ningún paquete de la aplicación con licencia prohibida (AGPL, SSPL) |
| 8 | paquetes_sospechosos | paquetes maliciosos conocidos y nombres a 1–2 letras de un paquete popular |

3. **Excepciones VEX**: si una vulnerabilidad no aplica, una analista lo documenta para **esa imagen** (digest) y ese
   aviso, con una justificación estándar de VEX y fecha de vencimiento (máximo 90 días). Queda auditado y se puede revocar.

**Falla cerrada:** si una regla no se puede evaluar (registro caído, Cosign sin responder) la imagen no se despliega.

## Arquitectura

```
                    ┌───────────── red interna de Docker ─────────────┐
 lab (pipeline CI) ─┼─ crane ─▶ registry:5000 (OCI) ◀─ cosign/syft ─ gate (FastAPI) ─── Postgres
  llave PRIVADA     │   imágenes, firmas y atestaciones     llave PÚBLICA  │ decisiones, VEX, auditoría
  (volumen signing) │                                       (solo lectura) │
                    └──────────────────────────────────────────────────────┼───────────────┘
                                                                           ▼
                                              web (nginx + React) 127.0.0.1:8087 → /api/*
```

- `src/supplyguard/`: el gate (`gate.py`), la política (`policy.py`), SBOM y typosquatting (`sbom.py`), Cosign y Syft
  (`verifier.py`), el pipeline real (`pipeline.py`) y las 13 imágenes del laboratorio (`lab.py`).
- `backend/supplyguard_api/`: API del gate y del panel (FastAPI + SQLAlchemy + Postgres).
- `frontend/`: panel en React + TypeScript.
- `policy/`: política, avisos de vulnerabilidad (ficticios) y lista de paquetes populares.

## Probarlo

Requisitos: Docker Desktop. Todo corre en local; el registro de imágenes no se publica fuera de Docker.

```bash
docker compose up --build -d --wait db registry gate web   # registro, gate y panel
docker compose run --build --rm lab                        # el pipeline construye y firma 13 imágenes y las prueba
```

Abre <http://localhost:8087>. Los tokens de analista (para crear o revocar excepciones en el panel):

```bash
docker compose exec gate cat /run/lab-secrets/analysts
```

Para apagar y borrar todo: `docker compose down -v`.

Sin Docker (solo las pruebas y las métricas con un verificador simulado):

```bash
pip install -e ".[api,dev]"
supplyguard metrics
pytest -q
```

Con `cosign` y `syft` instalados, `supplyguard check <imagen@sha256:…>` aplica la política a una imagen real
(variables `SUPPLYGUARD_POLICY` y `SUPPLYGUARD_TRUSTED_KEYS`).

### Conectarlo a Kubernetes

`/validate` recibe y responde un `AdmissionReview` v1: niega el Pod si **cualquiera** de sus contenedores (incluidos
los *init*) no pasa el gate. Se registra con un `ValidatingWebhookConfiguration` que apunte al servicio del gate con TLS.

## Resultados

**Laboratorio con herramientas reales** (registro OCI, Cosign v3.1.7, Syft v1.58.0, crane v0.22.1), 13 imágenes con
problemas conocidos. Positivo = el gate bloquea:

| Imágenes | TP | FP | FN | TN | Precisión | Recall | Motivo exacto |
|---|---|---|---|---|---|---|---|
| 13 | 11 | 0 | 0 | 2 | 1.0 | 1.0 | 13/13 |

"Motivo exacto" significa que cada imagen mala se bloqueó **solo** por las reglas que debía (no por casualidad).
Además:

- la imagen vulnerable con excepción se bloquea **antes** de la excepción y pasa **después**; al revocar la excepción se
  bloquea de nuevo;
- el webhook admite un Pod bueno y rechaza uno que mezcla una imagen buena con una sin firma;
- sin token de despliegue: 401; el webhook no es accesible desde fuera de Docker;
- las imágenes del laboratorio son **reproducibles**: el mismo código da el mismo digest en cada corrida.

**Pruebas de mutación** (romper el gate a propósito y ver que las pruebas lo detectan): ignorar la firma (4 pruebas
fallan), no revisar el digest del SBOM (1), excepción no atada al digest (4), excepciones sin vencimiento (1), cualquier
repositorio (4), no revisar la rama (3). Las métricas también tienen un negativo: una política permisiva da FN = 3.

**CI** (GitHub Actions): pruebas en Python 3.11–3.13 con métricas, build del panel, el laboratorio completo en Docker
Compose con verificaciones, y escaneo de seguridad (Gitleaks, Semgrep y Trivy).

## Limitaciones

- No usa el registro público de transparencia (Rekor) para no publicar nada: firma con llave y `--tlog-upload=false`.
- Los avisos de vulnerabilidad son **ficticios** y solo cubren paquetes de Python de la aplicación; en producción se
  usaría OSV o Trivy (incluyendo paquetes del sistema).
- La detección de typosquatting es por distancia de edición: no detecta un paquete malicioso con nombre original.
- Si alguien roba la llave privada o controla el pipeline, puede firmar lo que quiera (ver el modelo de amenazas).
- Las herramientas del gate traen 16 vulnerabilidades HIGH conocidas en sus dependencias de Go (dic. 2026); se
  corrigen cuando el proyecto oficial publique versión nueva.
- Datos y empresa ficticios. Detalles en [docs/threat-model.md](docs/threat-model.md) y [SECURITY.md](SECURITY.md).

## Licencia

MIT

---

**Created By: Carlos Atencia**
