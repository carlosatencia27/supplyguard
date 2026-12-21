# Modelo de amenazas (STRIDE) · SupplyGuard

**Qué se protege:** que en producción solo corra código que Acme Andina (empresa ficticia) construyó con su pipeline,
desde su repositorio y rama revisada, con un inventario (SBOM) verdadero y sin vulnerabilidades, licencias ni paquetes
que la política prohíbe.

**Activos:** la llave privada de firma del pipeline, la llave pública de confianza, la política, las excepciones (VEX),
el registro de decisiones y la base de datos.

## Flujo y fronteras de confianza

```
 Desarrollador ──git──▶ Pipeline de CI ──crane──▶ Registro OCI ◀──cosign verify / syft── Gate ──▶ decisión
   (rama main)         (llave PRIVADA,           (imágenes,        (llave PÚBLICA,           (permitir/negar)
                        Syft + Cosign)            firmas y           solo lectura)                 ▲
                                                  atestaciones)                                   │
                                     Kubernetes (webhook /validate) / CI-CD (POST /api/admission, token)
```

Fronteras: (1) pipeline ↔ registro, (2) registro ↔ gate (el registro NO es de confianza: el gate solo cree lo que está
firmado con una llave de confianza), (3) quien despliega ↔ gate, (4) analista ↔ panel.

## STRIDE

| # | Amenaza | Ejemplo en el laboratorio | Control | Prueba |
|---|---|---|---|---|
| S1 | **Suplantación** del pipeline: alguien sube una imagen a mano | `sin-firma` | firma Cosign obligatoria con una llave de confianza | lab + `test_each_bad_image…` |
| S2 | Firma con una llave que no es la del pipeline | `llave-ajena` | solo llaves de `trusted_keys`; la del atacante se rechaza | lab (Cosign real) |
| S3 | Registro o nombre parecido (`acme-andina.evil/…`) | `repo-ajeno` | lista de repositorios permitidos, revisada **antes** de contactar al registro | `test_reference_is_checked_before…` |
| T1 | **Manipulación**: mover una etiqueta (`:v1`) a otra imagen después de aprobarla | `por-etiqueta` | se despliega por digest (`@sha256:`), inmutable | lab |
| T2 | SBOM que miente (esconde un paquete vulnerable) | `sbom-falso` | el gate vuelve a inventariar la imagen con Syft y compara | lab + mutación |
| T3 | Reusar el SBOM firmado de otra imagen | — | el `subject` de la atestación debe ser el mismo digest | `test_sbom_for_another_digest…` |
| T4 | Pipeline que construye código de un fork o de una rama sin revisión | `desde-fork`, `rama-sin-revisar` | procedencia SLSA firmada: constructor, repositorio y rama permitidos | lab + mutación |
| T5 | Dependencia maliciosa o con typosquatting | `typosquatting` (`reqeusts`) | lista de paquetes maliciosos conocidos + distancia de edición a paquetes populares | lab |
| R1 | **Repudio**: "yo no aprobé esa excepción" | — | cada excepción guarda quién la creó (identidad del token) y queda en auditoría; revocar también | `test_vex_exception_flow` |
| R2 | No saber por qué se bloqueó un despliegue | — | cada decisión guarda las 8 reglas con su explicación | panel |
| I1 | **Divulgación** de la llave privada | — | la privada vive solo en el volumen `signing` (pipeline); el gate solo monta la pública, en solo lectura | `docker-compose.yml` |
| I2 | Contraseñas o tokens en el repositorio | — | secretos generados al iniciar en un volumen; Gitleaks en CI | CI `security` |
| D1 | **Denegación**: registro caído o Cosign colgado | — | tiempo límite y **falla cerrada** (regla "sin evaluar" = no se despliega) | `test_verifier_errors_fail_closed` |
| D2 | Abusar del gate para que consulte sitios arbitrarios (SSRF) | — | la referencia se valida (gramática OCI + repos permitidos) antes de cualquier conexión | `test_reference_is_checked_before…` |
| E1 | **Elevación**: excepción eterna o para otra imagen | — | excepción por digest **y** aviso, justificación VEX, máximo 90 días, solo analistas | `test_exception_is_per_digest…` |
| E2 | Desplegar sin pasar por el gate | — | el webhook de admisión de Kubernetes niega el Pod; `/api/admission` exige token de despliegue | lab (paso 3) |

## Riesgos aceptados y límites (honestos)

- **Sin registro de transparencia (Rekor)**: el laboratorio firma con `--tlog-upload=false` para no publicar nada en
  internet. En producción conviene firma *keyless* (OIDC + Fulcio + Rekor) o, con llave, guardarla en un KMS.
- **El pipeline es el ancla de confianza**: si alguien roba la llave privada o controla el pipeline, puede firmar lo que
  quiera. La procedencia ayuda (deja rastro de repositorio, rama y commit) pero no lo evita. Mitigación real: llave en
  KMS/HSM, constructores aislados (SLSA nivel 3) y rotación de llaves.
- **Los avisos de vulnerabilidad son ficticios** (`policy/advisories.json`) y solo cubren paquetes de PyPI de la
  aplicación. En producción se usaría OSV o Trivy, incluyendo los paquetes del sistema (deb/apk).
- **Typosquatting por distancia de edición** da falsos positivos con nombres cortos (por eso solo se revisan nombres de
  5+ letras) y no detecta un paquete malicioso con un nombre original.
- **El webhook `/validate` no tiene autenticación propia**: en Kubernetes real se expone con TLS y solo lo llama el API
  server. Aquí no está publicado fuera de la red de Docker (CI lo comprueba).
- **El panel (lecturas) no exige login**: está publicado solo en `127.0.0.1`. Las acciones (excepciones) sí exigen token.
- **Las herramientas del gate** (cosign, syft, crane) son binarios oficiales con versión fija; a diciembre de 2026 Trivy
  reporta 16 vulnerabilidades HIGH en sus dependencias de Go (librería estándar y compresión), que solo se corrigen con
  una nueva versión de esas herramientas. El sistema base se actualiza al construir (0 pendientes).
