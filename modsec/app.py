# Visor amigable de eventos ModSecurity / OWASP CRS
# ✔ Sin reglas duplicadas
# ✔ Matched Data solo donde corresponde
# ✔ Severidad real desde audit.log
# ✔ Buscador
# ✔ Auto refresh
# ✔ Ordenado por fecha/hora real

from flask import Flask, render_template_string, request
import os
import re
from datetime import datetime

LOG_PATH = "/var/log/modsecurity/audit.log"

app = Flask(__name__)

# -------------------------------------------------
# Parser del audit.log (VERSIÓN CORRECTA)
# -------------------------------------------------
def parse_log():
    if not os.path.exists(LOG_PATH):
        return []

    with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    # Cada transacción empieza en -A--
    transactions = re.split(r'(?=^--[A-Za-z0-9]+-A--)', content, flags=re.M)

    events = []

    for tx in transactions:
        if "--" not in tx or "Message:" not in tx:
            continue

        # -------------------------
        # Timestamp
        # -------------------------
        time_match = re.search(
            r'\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})',
            tx
        )
        if not time_match:
            continue

        dt = datetime.strptime(time_match.group(1), "%d/%b/%Y:%H:%M:%S")

        # -------------------------
        # URI
        # -------------------------
        uri_match = re.search(r'(GET|POST)\s+([^\s]+)', tx)
        uri = uri_match.group(2) if uri_match else "/"

        # -------------------------
        # Sección H (mensajes)
        # -------------------------
        h_section = re.search(r'--[A-Za-z0-9]+-H--(.*?)--[A-Za-z0-9]+-(Z|I)--', tx, re.S)
        if not h_section:
            continue

        h_block = h_section.group(1)

        # Cada Message se procesa por separado
        messages = re.findall(r'^Message:\s+(.*)$', h_block, re.M)

        for msg in messages:
            rule_id = re.search(r'\[id "(\d+)"\]', msg)
            msg_text = re.search(r'\[msg "([^"]+)"\]', msg)
            matched = re.search(r'\[data "Matched Data: ([^"]+)"\]', msg)
            severity = re.search(r'\[severity "([^"]+)"\]', msg)

            if not rule_id or not msg_text:
                continue

            events.append({
                "id": rule_id.group(1),
                "message": msg_text.group(1),
                "matched": matched.group(1) if matched else "",
                "severity": severity.group(1) if severity else "INFO",
                "uri": uri,
                "dt": dt,
                "date": dt.strftime("%Y-%m-%d"),
                "time": dt.strftime("%H:%M:%S")
            })

    # Más nuevos primero
    events.sort(key=lambda x: x["dt"], reverse=True)
    return events


# -------------------------------------------------
# HTML
# -------------------------------------------------
HTML = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Eventos de Seguridad - ModSecurity</title>

  <!-- Auto refresh -->
  <meta http-equiv="refresh" content="60">

  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>

<body class="bg-light">
<div class="container py-4">

  <h1 class="mb-1">Eventos de Seguridad - ModSecurity</h1>
  <p class="text-muted">
    🔄 Actualización automática cada 60 segundos ·
    📊 Total eventos visibles: <strong>{{ count }}</strong>
  </p>

  <!-- Buscador -->
  <form class="mb-4">
    <input
      type="text"
      name="q"
      value="{{ q }}"
      class="form-control"
      placeholder="Buscar por regla, URI, mensaje, severidad, fecha u hora…">
  </form>

  {% for e in events %}
    <div class="card mb-3
      {% if e.severity == 'CRITICAL' %} border-danger
      {% elif e.severity == 'WARNING' %} border-warning
      {% else %} border-secondary
      {% endif %}">

      <div class="card-body">

        <div class="d-flex justify-content-between">
          <h5 class="
            {% if e.severity == 'CRITICAL' %} text-danger
            {% elif e.severity == 'WARNING' %} text-warning
            {% else %} text-secondary
            {% endif %}">
            Regla {{ e.id }}
          </h5>

          <span class="badge bg-dark">
            🕒 {{ e.time }}
          </span>
        </div>

        <p class="text-muted mb-1">
          Fecha: {{ e.date }} | URI: {{ e.uri }}
        </p>

        <p><strong>Mensaje:</strong> {{ e.message }}</p>

        {% if e.matched %}
          <p>
            <strong>Valor detectado:</strong>
            <code class="
              {% if e.severity == 'CRITICAL' %}text-danger
              {% elif e.severity == 'WARNING' %}text-warning
              {% else %}text-secondary
              {% endif %}">
              {{ e.matched }}
            </code>
          </p>
        {% endif %}

        <span class="badge
          {% if e.severity == 'CRITICAL' %}bg-danger
          {% elif e.severity == 'WARNING' %}bg-warning text-dark
          {% else %}bg-secondary
          {% endif %}">
          {{ e.severity }}
        </span>

      </div>
    </div>
  {% else %}
    <div class="alert alert-secondary">
      No hay eventos registrados.
    </div>
  {% endfor %}

</div>
</body>
</html>
"""

# -------------------------------------------------
# Ruta principal
# -------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").lower().strip()
    events = parse_log()

    if q:
        events = [
            e for e in events
            if q in e["id"]
            or q in e["uri"].lower()
            or q in e["message"].lower()
            or q in e["severity"].lower()
            or q in e["date"]
            or q in e["time"]
        ]

    return render_template_string(
        HTML,
        events=events,
        count=len(events),
        q=q
    )


# -------------------------------------------------
# Main
# -------------------------------------------------
if __name__ == "__main__":
    print("Visor ModSecurity disponible en http://127.0.0.1:5001")
    app.run(host="0.0.0.0", port=5001, debug=True)
