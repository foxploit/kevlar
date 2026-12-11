## Resumen ejecutivo

- **Decisión:** qué CVEs nuevos entran cada semana en la cola de parcheo urgente (caben unos 20).
- **Problema:** solo el 0,31 % de los CVEs entra en el catálogo de explotados de CISA en menos de 90 días. CVSS >= 9 captura el 40,9 % de ellos marcando el 12,2 % de los CVEs; CVSS >= 7 marca el 49,9 %.
- **Solución:** un motor que ordena cada CVE nuevo y entrega al responsable una lista de los 20 primeros cada lunes, más un panel.
- **Resultado esperado:** más CVEs explotados capturados que con CVSS solo; si no, no se despliega ningún modelo.

## 1. Dataset

| Campo | Respuesta |
|---|---|
| Nombre | Dataset Kevlar: CVE + CISA KEV + EPSS |
| Editor y URL | NIST NVD (https://nvd.nist.gov); CISA KEV (https://www.cisa.gov/known-exploited-vulnerabilities-catalog); FIRST EPSS (https://www.first.org/epss) |
| Licencia (nombre exacto y enlace) | NVD: dominio público según NIST (https://nvd.nist.gov/developers/start-here), con aviso obligatorio de no respaldo por parte de NVD; CISA KEV: U.S. Government Works (https://www.usa.gov/government-works); FIRST EPSS: uso gratuito, se pide atribución (https://www.first.org/epss/) |
| Fecha de descarga y versión o última actualización | NVD: 2026-12-10, CVE API 2.0 (marca de tiempo del servidor 2026-12-10T14:47Z). KEV: versión del catálogo 2026.12.09, descargado el 2026-12-10. EPSS: modelo v2026.06.15, puntuaciones del 2026-12-10, descargado el 2026-12-10 |
| Granularidad: ¿qué es una fila? | Un CVE (un identificador de vulnerabilidad); las tres fuentes se unen por él |
| Periodo cubierto | NVD: CVEs publicados del 1988-10-01 al 2026-12-10 (82 % desde 2017). KEV: entradas añadidas del 2021-11-03 al 2026-12-09. Ventana de modelado: CVEs publicados del 2021-11-03 al 2026-09-11 |
| Tamaño: filas × columnas, MB | NVD: 444.717 × 12 campos extraídos (232 MB de JSON comprimido). KEV: 1.821 × 12 (1,9 MB). EPSS: 424.895 × 3 (3,0 MB). Ventana de modelado: 208.073 filas |
| Columnas clave: fechas, dimensiones, medidas, posible objetivo | Fechas: `published`, `last_modified` (NVD), `dateAdded` (KEV). Dimensiones: `cwe_first`, `cvss_severity`, `cvss_version`, `vuln_status` (NVD); vendor y producto por derivar de las configuraciones de NVD. Medidas: `cvss_score`, `epss`, `percentile`, `n_references`, `desc_len`. Objetivo candidato: `in_kev_90d` = el CVE entra en KEV en o antes de 90 días tras su fecha de publicación en NVD |
| Problemas de calidad ya detectados | Ver la lista bajo la tabla |
| Otras fuentes que planeas unir, si las hay | EPSS y KEV ya están unidos. FIRST publica además instantáneas fechadas de EPSS que podrían eliminar la fuga de EPSS; por comprobar |

Problemas de calidad medidos en los datos descargados:

- **Desbalanceo de clases:** 645 positivos entre 208.073 CVEs (0,31 %); la ventana empieza cuando empieza KEV, el 2021-11-03.
- **KEV antes que NVD:** 219 de los 645 positivos ya estaban en KEV al publicarse. K1 se reporta con los 645 (K1a) y con los 426 que entran después (K1b), porque el responsable ya conoce el primer grupo (ver 2.4).
- **Valores ausentes y mezclados:** se excluyen 19.509 CVEs rechazados (4,4 %); el 1,5 % no tiene CVSS y el 2,4 % no tiene CWE; las versiones de CVSS están mezcladas.
- **Fuga de información:** EPSS contiene las puntuaciones del 2026-12-10, y CVSS y CWE son valores del momento de la descarga, a menudo rellenados días después de la publicación.
- **Cambio de volumen:** 119.440 CVEs en 2026 frente a 49.972 en 2025 (x2,4); hace falta un split temporal.
- **Sesgo de cobertura (KEV):** KEV recoge la explotación comunicada a CISA, así que un CVE fuera de él es "no consta como explotado", y se inclina hacia el software federal de EE. UU. El modelo puede infravalorar el software menos presente allí; el efecto por vendor se mide cuando se extraigan los vendors.

## 2. Problema de negocio

### 2.1 Organización, departamento e interesado

- **Organización:** una empresa de servicios española ficticia de unos 500 empleados con un equipo de seguridad de seis personas; su inventario de software es simulado.
- **Departamento:** gestión de vulnerabilidades, dos personas, que deciden qué vulnerabilidades nuevas se parchean con urgencia.
- **Interesado:** el responsable de gestión de vulnerabilidades, que revisa la lista cada lunes y puede cambiar la cola urgente de esa semana.

### 2.2 Decisión a apoyar

Con esto, el responsable de gestión de vulnerabilidades decidirá **qué CVEs recién publicados entran cada semana en la cola de parcheo urgente**.

- **Capacidad:** unos 20 CVEs urgentes por semana, un supuesto; fija el tamaño de la lista *k*.
- **Sin inventario real:** el modelo se entrena con todo el catálogo y la lista se filtra con un fichero de configuración de vendors y productos.
- **Momento y errores:** solo se pueden usar los campos conocidos en la publicación y la etiqueta llega 90 días después; un CVE explotado que se escapa deja sistemas expuestos, una falsa alarma gasta capacidad. No intervienen datos personales.

Alternativas, medidas en la ventana: CVSS >= 9 marca el 12,2 % de los CVEs y captura el 40,9 % de los explotados; CVSS >= 7 captura el 88,1 % pero marca el 49,9 %, por encima de la capacidad. El triaje manual no escala a 50.000 CVEs al año.

### 2.3 Hipótesis

El **recall@20 agrupado** es la proporción de CVEs que entran en KEV en menos de 90 días y aparecen entre los 20 primeros de su semana de publicación, agrupada sobre todo el periodo de prueba. Prioridad: H1, H3, H2, H4.

| | |
|---|---|
| **H1** | *Enunciado*: CVSS solo ordena mal los CVEs explotados; añadir CWE, referencias y longitud de la descripción sube el recall@20. |
| Métrica | Recall@20 agrupado en el año de prueba, solo CVSS frente al modelo. |
| Dirección esperada | Modelo claramente superior. |
| Cómo se prueba | Split temporal; gráfico de barras con intervalo bootstrap. |
| Si es cierta → | El responsable usa la lista del modelo. |
| Si es falsa → | El responsable mantiene CVSS más reglas simples. |

| | |
|---|---|
| **H2** | *Enunciado*: los CVEs explotados se concentran en pocos vendors. |
| Métrica | Proporción de positivos en manos de los diez vendors principales, frente a su proporción de todos los CVEs, en el año de prueba. |
| Dirección esperada | Más del 40 % de los positivos frente a menos del 15 % de los CVEs. |
| Cómo se prueba | Curva de Lorenz y tabla de los diez primeros. |
| Si es cierta → | Prioridad a esos vendors. |
| Si es falsa → | El vendor no es señal de prioridad. |

| | |
|---|---|
| **H3** | *Enunciado*: algunos CWE tienen una proporción de explotados mucho mayor. |
| Métrica | Tasa de positivos por CWE (al menos 200 CVEs) frente al 0,31 %, como lift. |
| Dirección esperada | Unos pocos CWE con varias veces la tasa global. |
| Cómo se prueba | Tabla y gráfico de barras. |
| Si es cierta → | El responsable sube la prioridad de esos CWE. |
| Si es falsa → | CWE no es una regla de prioridad. |

| | |
|---|---|
| **H4** | *Enunciado*: un modelo entrenado con años pasados sigue funcionando el año siguiente. |
| Métrica | Caída relativa del recall@20 agrupado entre la validación cruzada y el año siguiente. |
| Dirección esperada | Menos del 20 %. |
| Cómo se prueba | Entrenar hasta el año Y y probar en Y+1; gráfico de líneas. |
| Si es cierta → | Reentrenar cada año. |
| Si es falsa → | Reentrenar cada trimestre y vigilar cada semana. |

### 2.4 KPIs

| KPI | Definición y fórmula | Granularidad | Comparado por | Objetivo |
|---|---|---|---|---|
| **K1 Recall@20 agrupado** (H1) | Positivos en el top 20 semanal entre todos los positivos. **K1a**: todos los positivos. **K1b**: solo los que entran en KEV tras la publicación | Periodo de prueba, agrupado | CVSS y modelo | K1b decide H1: por encima de CVSS |
| **K2 Carga al 80 % de recall** (H1) | Menor proporción de CVEs marcados para capturar el 80 % de los positivos | Periodo de prueba | CVSS y modelo | Muy por debajo de CVSS |
| **K3 Precisión@20** | Positivos en el top 20 entre 20 por el número de semanas | Lista semanal, agrupada | CVSS y modelo | Por encima de CVSS; techo de ~13 % |
| **K4 PR-AUC** | Precisión media sobre todos los CVEs | CVE | CVSS y modelo | Por encima de CVSS; el azar es 0,31 % |
| **K5 Estabilidad anual** (H4) | (Recall@20 en validación cruzada − recall@20 del año siguiente) / recall@20 en validación cruzada | Año de prueba | Año | Menos del 20 % |

Todos los KPIs usan el último año de la ventana. K1 es el KPI principal, K3 muestra su coste en falsas alarmas, K2 traduce la diferencia en trabajo de parcheo y K4 compara modelos. Los 219 positivos que ya estaban en KEV cuentan solo en K1a; K2 a K5 usan la base de K1b. Los objetivos numéricos se fijan en el notebook de modelado, una vez medida la línea base.

## 3. Diseño de la solución

### 3.1 Tipo de solución

La solución principal es un **motor analítico** con un **panel de gestión** como salida.

- **Entradas:** CVEs publicados la semana anterior (NVD), estado en KEV, EPSS si las instantáneas fechadas eliminan la fuga, y el fichero de configuración del stack; solo campos conocidos en el momento de la predicción.
- **Lógica:** un modelo entrenado con split temporal puntúa cada CVE según su probabilidad de entrar en KEV en 90 días; la lista se filtra por stack y se ordena, con CVSS como referencia.
- **Salidas:** el top 20 semanal y un panel con K1 a K5.

Se dejó fuera una capa what-if por alcance.

### 3.2 Arquitectura

```mermaid
flowchart LR
    A[Fuente<br/>NVD API, KEV JSON, EPSS CSV] --> B[Ingesta<br/>script de descarga, completa y semanal incremental]
    B --> C[Limpieza y calidad<br/>paquete kevlar, comprobación de consistencia]
    C --> D[Modelo de datos<br/>parquet, una fila por CVE + tabla CVE-producto]
    CFG[Configuración del stack<br/>vendors y productos] --> E
    D --> E[Analítica / motor<br/>pipeline scikit-learn + referencia CVSS]
    E --> F[Panel<br/>HTML estático con plotly: top 20 + K1-K5]
    F --> G((Responsable de gestión de vulnerabilidades<br/>decisión del lunes))
```

| Capa | Qué hace en tu proyecto | Herramienta | Refresco |
|---|---|---|---|
| Fuente | Registros de NVD, KEV y EPSS | NVD CVE API 2.0, KEV JSON, EPSS CSV | Diario; KEV cuando CISA añade |
| Ingesta | Descarga reanudable con manifiesto; completa para el histórico, incremental semanal | `download_data.py` | Semanal, lunes |
| Limpieza y calidad | Descarta CVEs rechazados, deriva objetivo y features; se detiene si falla la comprobación | paquete `kevlar`, `check_data.py` | En cada ingesta |
| Modelo de datos | Una fila por CVE más una tabla puente CVE-vendor-producto | Parquet, pandas | En cada limpieza |
| Analítica / motor | Puntúa, filtra por stack, ordena; calcula el ranking CVSS y K1 a K5 | pipeline scikit-learn en `project/model.joblib` | Semanal; reentrenado según H4 |
| Panel | Top 20 y KPIs de ambos rankings en una página | HTML estático con plotly | Semanal |

**Operación.** Un lote manual cada lunes antes de la revisión del responsable. El modelo se reentrena cada año si la caída del recall@20 es inferior al 20 %, y cada trimestre en caso contrario. El responsable es dueño de la lista y de *k*; el equipo de seguridad lo es del pipeline, del modelo y del fichero del stack.

**Almacenamiento.** Todo vive en `foxploit/kevlar` bajo `project/`; las descargas en bruto se ignoran en git y se reconstruyen con `download_data.py`; el parquet y el modelo se commitean si pesan menos de 50 MB. El código de limpieza está en el paquete importable `kevlar`.

**Cambios de formato.** La comprobación de consistencia falla, el lote se detiene sin lista nueva y la lista anterior queda marcada con su fecha.

| Riesgo | Efecto | Mitigación |
|---|---|---|
| NVD analiza tarde, así que CVSS y CWE están vacíos | Peor ordenación | Momento de predicción fijado según la completitud de campos |
| Etiquetas tardías; información futura en las features | Métricas optimistas | Split temporal, KPIs sobre CVEs de al menos 90 días, EPSS fechado o ninguno |
| Deriva (volumen x2,4 en 2026) | El recall@20 baja sin que se note | K5, reentrenamiento según H4, recall@20 en el panel |
| El responsable confía demasiado en la lista | Un CVE explotado fuera del top 20 se lee como seguro | El panel indica el recall@20; CVSS visible junto a cada CVE |

## 4. Autocomprobación

| Criterio | Nivel | Evidencia | Hueco hasta el nivel siguiente |
|---|---|---|---|
| Dataset | Distinction | Ficha completa, licencias, problemas cuantificados, EPSS unido, límites y su efecto en la decisión | Sesgo de KEV por vendor aún sin medir |
| Encuadre del problema | Merit | Interesado, decisión, restricciones, alternativas medidas (2.1, 2.2) | Encaje en la estrategia; carga de los equipos de infraestructura |
| Hipótesis y KPIs | Merit, cerca de Distinction | Cuatro hipótesis priorizadas; cinco KPIs con sus compromisos (2.3, 2.4) | Objetivos numéricos aún sin fijar |
| Solución y arquitectura | Merit | Tipo elegido; todas las capas, refresco, propietarios, riesgos (3.1, 3.2) | Capas sin comparar con alternativas |
| Comunicación | Merit, cerca de Distinction | Resumen ejecutivo, ficha, diagrama, fuentes en APA, dentro del límite de longitud | El resumen no llega a ser una página completa |

## 5. Referencias

- National Institute of Standards and Technology. (2026). *National Vulnerability Database, CVE API 2.0* [Data set]. https://nvd.nist.gov/developers/vulnerabilities
- Cybersecurity and Infrastructure Security Agency. (2026). *Known Exploited Vulnerabilities Catalog* [Data set]. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Forum of Incident Response and Security Teams. (2026). *Exploit Prediction Scoring System (EPSS)* [Data set]. https://www.first.org/epss/

This product uses data from the NVD API but is not endorsed or certified by the NVD. (Este producto usa datos de la API de NVD pero no está respaldado ni certificado por NVD.)
