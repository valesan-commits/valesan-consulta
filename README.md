# Valesan Consulta

**Versión actual: 1.2** (13/12/2026)

App de **solo consulta** para el móvil (presupuestos, facturas, clientes y resumen) de Valesan Facturación.

- No contiene ningún dato: los datos llegan en el archivo cifrado `Valesan_Consulta.vsc` que genera Valesan
  (AES-256-GCM, clave derivada de la contraseña con PBKDF2-SHA256, 600.000 vueltas).
- Los datos se guardan cifrados solo en el móvil y se abren con la contraseña o con la huella (llave de acceso).
- Funciona sin conexión una vez instalada.
