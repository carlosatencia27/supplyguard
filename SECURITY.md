# Seguridad

## Reportar una vulnerabilidad

Es un proyecto de portafolio. Si encuentras un problema de seguridad, abre un *issue* sin detalles explotables y pide un
canal privado, o usa "Report a vulnerability" (GitHub Security Advisories) en este repositorio.

## Qué hace el proyecto para cuidarse a sí mismo

- **Sin secretos en el repositorio.** Tokens y la contraseña de la llave de firma se generan al iniciar
  (`init_secrets.py`) en un volumen de Docker. La llave privada solo la monta el pipeline; el gate solo ve la pública.
- **Falla cerrada.** Si una regla no se puede evaluar (registro caído, Cosign o Syft sin responder), la imagen no se
  despliega.
- **La referencia se valida antes de cualquier conexión** (gramática OCI y repositorios permitidos), para que nadie use
  el gate para consultar sitios arbitrarios.
- **Tokens comparados en tiempo constante** (`hmac.compare_digest`); la identidad de quien aprueba sale del token, no
  del cuerpo de la petición.
- **Contenedores sin root** (usuario 10001), panel con CSP estricta y publicado solo en `127.0.0.1`.
- **CI** con Gitleaks (secretos), Semgrep (código) y Trivy (dependencias y Dockerfiles), acciones fijadas por SHA.

## Limitaciones conocidas

- El laboratorio no usa Rekor (`--tlog-upload=false`) para no publicar nada en internet.
- Las herramientas del gate (cosign v3.1.7, syft v1.58.0, crane v0.22.1) traen 16 vulnerabilidades HIGH conocidas en
  sus dependencias de Go (Trivy, diciembre de 2026). Se corrigen subiendo de versión cuando el proyecto oficial publique
  una nueva. El sistema base se actualiza al construir la imagen.
- Ver `docs/threat-model.md` para los riesgos aceptados.
