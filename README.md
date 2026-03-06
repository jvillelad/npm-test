# KNOX Vulnerable Lab (Node.js + npm)

Aplicación **intencionalmente vulnerable** para pruebas defensivas de laboratorio con KNOX.

## Uso previsto
Solo para:
- laboratorio local
- VM aislada
- red privada
- validación de SAST, SCA, secrets, policy checks y findings web

No debe exponerse a internet ni reutilizarse en producción.

## Vulnerabilidades intencionales incluidas
- Secretos hardcodeados y archivo `.env` versionado
- Dependencias npm desactualizadas o con historial de CVEs
- CORS permisivo
- Headers de seguridad ausentes
- Gestión de sesión débil
- Contraseñas en texto plano
- IDOR (`/profile/:id`)
- Reflected XSS (`/search?q=`)
- Stored XSS (`/comments`)
- Path Traversal (`/download?file=`)
- Auth bypass por header de depuración (`/admin`)
- Enumeración de usuarios (`/login`)

## Requisitos
- Node.js 18+
- npm 9+

## Instalación
```bash
npm install
npm start
```

Aplicación disponible en:
- http://localhost:3000

## Credenciales de laboratorio
- `admin / password`
- `alice / alice123`
- `bob / bob123`

## Hallazgos esperados en KNOX
- Secrets detection
- Dependency risk / SCA findings
- Weak session config
- Unsafe input handling
- Reflected/stored XSS patterns
- Insecure file handling
- IDOR / broken access control patterns
- Insecure debug/admin logic

## Estructura
```text
knox-vuln-lab/
├─ .env
├─ package.json
├─ README.md
├─ public/
├─ uploads/
│  └─ note.txt
└─ src/
   ├─ app.js
   └─ views/
      ├─ index.ejs
      ├─ login.ejs
      ├─ comments.ejs
      ├─ profile.ejs
      ├─ search.ejs
      └─ admin.ejs
```

## Nota
Este proyecto se entrega únicamente para **pruebas controladas** y validación de capacidades de KNOX.
