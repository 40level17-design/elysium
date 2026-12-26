# ElysiumX | Auth — Custom Licensing & Auth Server (Render Ready)

A self-hosted KeyAuth-style authentication & licensing server with a dark admin dashboard, user/key management, HWID locking, role-based access (`admin` vs `client`), Discord webhook alerts, and PostgreSQL/SQLite support.

## Local Run (Windows)

```powershell
cd c:\ElysiumX-Aimkill\Exe-Backup\Exe-Backup\DivineAuth
dotnet run
```

Open `http://localhost:5050` in your browser.
Default login: `admin` / `admin123` (stored in local SQLite `./data/elysiumx_auth.db`).

## Deploy to Render

1. Push the project folder to a GitHub repository.
2. Create a free PostgreSQL database on **Neon** / **Supabase** / **Render Postgres** and copy its connection URL (`postgresql://...`).
   > Why Postgres? Render's free web tier resets local disk files on restart/redeploy, so using `DATABASE_URL` keeps your users and keys permanent.
3. On **Render**, click **New + -> Web Service** -> connect your GitHub repo:
   - **Runtime**: `Docker`
   - **Health Check Path**: `/health`
   - **Environment Variables**:
     - `DATABASE_URL` = your PostgreSQL connection string
     - `AUTH_SECRET` = any random 32+ character string
     - `ADMIN_USER` = your admin username
     - `ADMIN_PASS` = your strong admin password
4. Once deployed, open your Render URL (`https://your-service.onrender.com`), log in, and copy **App Name**, **Owner ID**, and **App Secret** from the Overview tab into `ElysiumX`'s `SapphireApplication.cs`.

## Client API Endpoints

- `POST /api/v1/init` — `{ name, ownerId, secret, version }`
- `POST /api/v1/login` — `{ name, ownerId, secret, version, username, password, hwid }`
- `POST /api/v1/license` — `{ name, ownerId, secret, version, key, hwid }`
- `POST /api/v1/register` — `{ name, ownerId, secret, version, username, password, key, hwid }`
