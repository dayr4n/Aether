import io
from matplotlib import pyplot as plt
import requests

# Importas tus variables desde tu settings.py
from server.config.settings import botTOKEN, chatID


def send_alert(ip, network, cpu, disk, severity, title, description):
  """Genera el gráfico de rendimiento con estilo neón y envía
  la alerta completa directamente à Telegram usando settings.py.
  """
  # 1. Procesar los datos de CPU de forma segura
  if isinstance(cpu, dict):
    val_cpu = cpu.get("usage", 50.0)
    tiempo = [0, 1, 2, 3, 4]
    uso_cpu = [val_cpu, val_cpu, val_cpu, val_cpu, val_cpu]
  elif isinstance(cpu, (list, tuple)):
    tiempo = list(range(len(cpu)))
    uso_cpu = cpu
  else:
    try:
      val_cpu = float(cpu)
    except (TypeError, ValueError):
      val_cpu = 0.0
    tiempo = [0, 1, 2, 3, 4]
    uso_cpu = [val_cpu, val_cpu, val_cpu, val_cpu, val_cpu]

  # 2. Configuración del gráfico (estilo trading/neón)
  fig, ax = plt.subplots(figsize=(10, 5))

  fig.patch.set_facecolor("#1e1e1e")
  ax.set_facecolor("#1e1e1e")

  ax.spines["top"].set_visible(False)
  ax.spines["right"].set_visible(False)
  ax.spines["left"].set_color("#555555")
  ax.spines["bottom"].set_color("#555555")

  ax.tick_params(colors="#888888", labelsize=10)
  ax.xaxis.label.set_color("#888888")
  ax.yaxis.label.set_color("#888888")
  ax.title.set_color("#ffffff")
  ax.grid(True, linestyle="--", alpha=0.2, color="#ffffff")

  # Título del gráfico
  ax.set_title(
      f"ALERTA SIEM - IP: {ip} | Red: {network}",
      fontsize=12,
      pad=15,
      weight="bold",
  )

  (linea,) = ax.plot(
      tiempo, uso_cpu, color="#00ffcc", linewidth=2.5, label="CPU Usage (%)"
  )
  ax.fill_between(tiempo, uso_cpu, color="#00ffcc", alpha=0.15)

  ax.legend(
      loc="upper left",
      facecolor="#252525",
      edgecolor="none",
      labelcolor="#ffffff",
  )
  ax.set_ylim(0, 100)
  plt.tight_layout()

  # 3. Guardar el gráfico en memoria
  img_buffer = io.BytesIO()
  plt.savefig(
      img_buffer,
      format="png",
      facecolor=fig.get_facecolor(),
      edgecolor="none",
      dpi=100,
  )
  img_buffer.seek(0)
  plt.close(fig)

  # 4. Envío a Telegram con el mensaje formateado y completo
  telegram_url = f"https://api.telegram.org/bot{botTOKEN}/sendPhoto"

  # Dependiendo de la severidad, ponemos un icono u otro
  icono_severidad = "🔴" if str(severity).upper() == "CRITICAL" else "🟠" if str(severity).upper() in ["HIGH", "WARNING"] else "🔵"

  mensaje_caption = (
      f"🚨 *ALERTA DE SEGURIDAD / SIEM* 🚨\n\n"
      f"{icono_severidad} *Severidad:* {severity}\n"
      f"📌 *Alerta:* {title}\n"
      f"📝 *Detalle:* {description}\n\n"
      f"🌐 *IP del Agente:* {ip}\n"
      f"🔌 *Interfaz/Red:* {network}\n"
      f"💾 *Estado Disco:* {disk}\n\n"
      f"📊 _Gráfico de rendimiento adjunto._"
  )

  try:
    files = {
        "photo": ("alert_chart.png", img_buffer, "image/png"),
    }
    data = {
        "chat_id": chatID,
        "caption": mensaje_caption,
        "parse_mode": "Markdown",
    }

    response = requests.post(telegram_url, data=data, files=files, timeout=10)

    if response.status_code == 200:
      print(f"[+] Alerta súper completa enviada a Telegram para la IP: {ip}")
    else:
      print(
          "[-] Error al enviar a Telegram. Código:"
          f" {response.status_code} - {response.text}"
      )

  except requests.exceptions.RequestException as e:
    print(f"[-] Error de conexión con la API de Telegram: {e}")
