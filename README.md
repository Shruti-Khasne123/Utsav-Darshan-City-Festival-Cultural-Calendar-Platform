# Utsav Darshan

A React + TypeScript festival and cultural discovery platform with an Express API and MongoDB persistence.

## Stack

- React 19, TypeScript, Vite
- Express API (same server for local development)
- MongoDB with Mongoose
- Tailwind CSS and Lucide React

## Run locally

Requirements: Node.js 22.12+ and npm.

```bash
npm ci
cp .env.example .env
npm run dev
```

Open the local URL printed by Vite/Express (normally http://localhost:3000).

For local development, MongoDB is optional; the app can use its local JSON store. The local store is intentionally ignored by Git.

## Deployment architecture

- **Frontend:** Vercel (Vite static build)
- **Backend:** Render (Express service)
- **Database:** MongoDB Atlas

The Express server must not be deployed as a Vercel static site. Deploy it as a Render Web Service, then configure Vercel to proxy `/api/*` to that service.

### 1. Create MongoDB Atlas database

1. Create an Atlas project and cluster.
2. Create a database user and password.
3. Add the Render service's outbound IPs to Atlas Network Access. If your Render plan does not provide stable outbound IPs, use an appropriately secured Atlas access policy for your deployment.
4. Copy the Node.js connection string and replace the username, password and database name as required.

### 2. Deploy the backend to Render

1. Push this repository to GitHub.
2. In Render, create **New → Web Service** and connect the repository.
3. Use:
   - Runtime: Node
   - Build command: `npm ci --include=dev`
   - Start command: `npm start`
   - Health check path: `/api/auth/setup-status`
4. Add environment variables:
   - `NODE_ENV=production`
   - `MONGODB_URI=<your MongoDB Atlas connection string>`
5. Deploy and copy the service URL, for example `https://your-service.onrender.com`.

`render.yaml` is included as a Blueprint alternative. Set `MONGODB_URI` securely in Render; do not commit it.

### 3. Configure Vercel

1. Open `vercel.json`.
2. Replace `https://YOUR-RENDER-SERVICE.onrender.com` with your actual Render service URL.
3. Commit and push the change.
4. Import the GitHub repository into Vercel.
5. Use Vite, build command `npm run build`, and output directory `dist`.
6. Deploy.

The Vercel rewrite sends `/api/*` requests to Render and serves the React SPA for other routes.

### 4. First-run admin setup

On the deployed site, use the app's first-run admin claim/setup flow. Choose a strong, unique password. The initial admin claim should be completed only by the intended owner.

## GitHub safety checklist

Before pushing:

- Never commit `.env`, `.env.local`, credentials, API keys or MongoDB connection strings.
- `data/*.json` is ignored because the local JSON store may contain personal user records, password hashes and session data.
- Do not upload `node_modules/` or `dist/`.
- Do not place production user data in the repository.

## Common commands

```bash
npm run dev       # local development server
npm run build     # build the frontend
npm start         # start Express server (Render)
npm run lint      # TypeScript check
```

## Important deployment note

Production startup intentionally requires `MONGODB_URI`. Render's local filesystem is not a durable database, so the app will fail clearly rather than silently saving production users to an ephemeral JSON file.


## Deploying the full application to Vercel

This project exposes its Express API through the Vercel Node.js function at `api/[...path].ts`.

In the Vercel project settings, add the following Production environment variables:

- `NODE_ENV` = `production`
- `MONGODB_URI` = your MongoDB Atlas connection string (keep it private; never add it to frontend variables or commit it)

Then redeploy the project. The frontend calls same-origin `/api/...` routes, which are handled by the Vercel function. MongoDB Atlas must allow connections from Vercel; for initial testing, the Atlas IP access list may need `0.0.0.0/0`, with database credentials restricted and rotated if exposed.
