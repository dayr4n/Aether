<div align="center">
  <img src="assets/banner.png" alt="Aether Banner" width="100%" />

  <br />

  <h1>AETHER</h1>
  <p><strong>Motor ligero de telemetría, detección de anomalías y respuesta automatizada en tiempo real.</strong></p>

  <!-- BADGES (Cambia 'dayr4n/Aether' por el nombre exacto de tu repo) -->
  <p>
    <img src="https://img.shields.io/github/v/release/dayr4n/Aether?style=for-the-badge&color=8A2BE2&labelColor=0D1117" alt="Release" />
    <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white&labelColor=0D1117" alt="Python" />
    <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white&labelColor=0D1117" alt="PostgreSQL" />
    <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white&labelColor=0D1117" alt="Docker" />
    <img src="https://img.shields.io/github/license/dayr4n/Aether?style=for-the-badge&color=00BFFF&labelColor=0D1117" alt="License" />
  </p>

  <p>
    <a href="#-arquitectura">Arquitectura</a> •
    <a href="#-características-clave">Características</a> •
    <a href="#-despliegue-rápido">Despliegue</a> •
    <a href="#-motor-de-reglas">Motor de Reglas</a> •
    <a href="#-roadmap">Roadmap</a>
  </p>
</div>

---

## ⚡ Sobre el proyecto

**Aether** es una plataforma SIEM (Security Information and Event Management) modular diseñada para monitorizar infraestructura crítica sin la sobrecarga de recursos de las soluciones tradicionales. Combina agentes ligeros de telemetría con un motor de reglas configurable y alertas instantáneas.

> [!IMPORTANT]
> *(Nota para ti: En GitHub este bloque se verá como una alerta azul/morada oficial. En Obsidian se verá como un callout estándar. ¡Ambos lo soportan!)*
> **Aether está optimizado para entornos Linux**, ejecutando recolección de métricas a bajo nivel con impacto mínimo en CPU y RAM.

---

## 🧠 Arquitectura

Flujo de datos desde el nodo monitorizado hasta el panel de control y alertas:

```mermaid
graph LR
    A[🖥️ Host / Agente psutil] -->|JSON / HTTPS| B(⚙️ API Collector Flask)
    B --> C[(🗄️ PostgreSQL)]
    B --> D{🛡️ Motor de Reglas}
    D -->|Umbral Superado| E[📲 Alerta Telegram Bot]
    
    style A fill:#161b22,stroke:#00bfff,stroke-width:2px,color:#fff
    style B fill:#161b22,stroke:#8a2be2,stroke-width:2px,color:#fff
    style C fill:#161b22,stroke:#4169e1,stroke-width:2px,color:#fff
    style D fill:#161b22,stroke:#ff6b6b,stroke-width:2px,color:#fff
    style E fill:#161b22,stroke:#2ea043,stroke-width:2px,color:#fff
    style F fill:#161b22,stroke:#f0883e,stroke-width:2px,color:#fff
