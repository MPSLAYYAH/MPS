# Madina Public School — School App

**Building Nation With Quality Education**

A simple school app for Madina Public School (Principal: Ghulam Mustafa):

- **Students:** add, list, edit and delete students — Name, Father Name, Class (Nursery, Prep, 1–10), Registration No, WhatsApp Number. The school adds students itself.
- **Attendance:** pick a date and class, mark each student Present / Absent, and save.
- **Absent list:** for any date, see absent students with a **WhatsApp** button for each — it opens WhatsApp with a ready-made absent message to the parent. Pakistani numbers starting `03` are automatically converted to `923` format for WhatsApp.
- **Notice:** type one message, choose **All Classes** or a single class, and get a per-parent **Send** list. Sent parents are marked in the list on screen.

The app is in English, short and clear, and works on mobile phones.

## Important notes

- **PIN lock (v2).** The app opens only with the school PIN. Anyone who gets the link but does not know the PIN cannot see students, WhatsApp numbers or attendance. The PIN is **not** in this code and **not** on GitHub — set it in Render as environment variable `APP_PIN` (see Step 2 below). Teachers enter the same PIN once on each phone; it stays saved on that phone until Logout or a service restart.
- **Data storage:** data is kept in a local file, `data.json`, in the project root (created automatically if missing).
- **Render free tier warning:** on Render's free plan the disk is **ephemeral** — saved data **can reset when the service restarts or is redeployed**. This package is for the **free test link**. For daily permanent use, upgrade the data storage to Postgres later (and/or use a paid Render plan with a persistent disk).

## Run locally (optional test)

```bash
npm install
npm start
```

Then open `http://localhost:3000`.

---

## Step 1 — Put the code on GitHub

> **If you already uploaded the old (v1) files to GitHub:** upload these v2 files the same way — GitHub will replace the old files. Do **not** upload the ZIP file itself, only the files inside it (see step 6).

1. Go to **github.com** and sign in (make a free account first if you do not have one).
2. Click **+** (top right) → **New repository**.
3. Repository name: **madina-school-app**
4. Keep it **Public**, do not tick any extra boxes, and click **Create repository**.
5. On the new repository page, click **uploading an existing file**.
6. **Unzip** `madina-school-app.zip` on your computer first. Open the unzipped folder and select **all the files and the `public` folder inside it** — `package.json`, `server.js`, `README.md`, `render.yaml`, `.gitignore`, and `public/index.html` — and drag them onto the GitHub upload page.
   - ⚠️ Upload the **contents** of the folder at the repository root. Do **not** upload the outer folder itself — `package.json` must sit at the top level of the repository, not inside another folder.
7. Click **Commit changes**.

## Step 2 — Deploy on Render

1. Go to **render.com** and sign in.
2. Click **New** → **Web Service**.
3. Choose **Git Provider** → **GitHub**, and connect / authorize GitHub if asked.
4. Select the **madina-school-app** repository.
5. Fill the settings exactly:
   - **Name:** `madina-school-app` (or any name — this becomes part of your free link)
   - **Runtime:** **Node**
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Instance Type:** **Free**
   - **Environment Variables:** click **Add Environment Variable** (or after creating, go to **Environment** in the left menu) and add:
     - **Key:** `APP_PIN`
     - **Value:** your own 4-digit school PIN — choose a number only you and your 11 teachers know, do not use 1234, and tell it only to them. **Do not put the PIN in GitHub or in the code.**
     - Click **Save Changes**. If you added it after deploy, Render restarts the service — that is normal.
6. Click **Create Web Service / Deploy**. Wait for the build to finish (a few minutes).
7. Render gives you a free link like `https://madina-school-app.onrender.com` — open it to test: add one student, mark attendance, and try the WhatsApp button.
8. Share the link with teachers. On a phone, open the link in the browser and choose **Add to Home Screen** — it will work like an app icon.
9. Note: a free Render service sleeps when idle, so the first open after a break can take about a minute.

### Alternative: Render Blueprint

Instead of Step 2's manual settings, in Render choose **New → Blueprint**, connect the same **madina-school-app** repository, and Render will read the included **`render.yaml`** file and create the free Web Service with the settings above automatically.

## Later upgrades (when ready)

- Add a custom domain in Render → your service → **Settings → Custom Domains**.
- Move data to **Postgres** so student records and attendance do not reset on restart/redeploy.
- PIN: already added in v2 (see above). Change the PIN any time by changing `APP_PIN` in Render and redeploying/restarting the service.
