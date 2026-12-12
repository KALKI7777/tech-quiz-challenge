# Tech Quiz Challenge — Outside (public) edition

A public version of the quiz for anyone, including people outside HCLTech and Cisco. Participants create their own account with a username, first name, last name and password. The app does not ask for SAP IDs or any company data. All data is stored in MongoDB Atlas.

- **Questions:** Default draw for the outside quiz: 3 Networking + 2 Aptitude per attempt, from `data/networking_questions.json` and `data/reasoning_questions.json`. The admin panel can change the number of questions per quiz; the category mix is scaled proportionally and capped by what the banks contain. The internal Cisco security banks are deliberately **not** committed to this public repository; they are only needed for `IDENTITY_MODE=sap_id` runs and can be kept locally (see `.gitignore`).
- **One attempt per username.**
- **Admin panel** (`/admin`): schedule slots, timer, questions-per-quiz, leaderboard reveal, CSV backup/restore, add/edit/delete scores. It also shows registered accounts, where you can reset a password or delete an account (which also removes that person's quiz result and any in-progress attempt), and exports the account list (without password hashes) as CSV.
- **Passwords** are stored only as salted PBKDF2-SHA256 hashes.
- **Schedule defaults to OFF**, so a fresh install is playable by anyone. Turn enforcement ON and enter real slots to run a timed event; no event dates are baked into the code.
- **Failed logins are rate-limited** per IP/username, and admin passcode attempts per IP.

## 1. Create the database (MongoDB Atlas, free)

1. Sign up at https://cloud.mongodb.com and create a **free M0** cluster. Choose **AWS / Singapore (ap-southeast-1)** or the region nearest to your participants.
2. Go to **Database Access** and add a user with a password. Give it the "Read and write to any database" role.
3. Go to **Network Access** and add `0.0.0.0/0`. Free hosts have no fixed IP, so this is required.
4. Go to **Connect → Drivers** and copy the `mongodb+srv://...` string. Replace `<password>` in it with the user's password.

The app creates the `cisco_quiz` database, its collections and its indexes automatically.

## 2. Run locally (optional)

```bash
cp .env.example .env        # then fill in MONGODB_URI, ADMIN_KEY, SECRET_KEY
pip install -r requirements.txt
uvicorn server:app --port 8601
```

Open http://localhost:8601. To test without Mongo, set `REQUIRE_MONGO=0` and leave `MONGODB_URI` empty; data then goes into `data/*.json`.

## 3. Deploy on Render (free)

1. Push this folder to its own GitHub repository. Do **not** include `.env`.
2. In Render, go to **New → Blueprint** and pick the repository. It reads `render.yaml`.
3. When prompted, enter `MONGODB_URI` and `ADMIN_KEY`. `SECRET_KEY` is generated for you.
4. Keep Render's region the **same as Atlas** (`singapore` in `render.yaml`). A region mismatch adds delay to every save.

### Avoid the "sleeping server" delay

Free Render services go to sleep after 15 minutes without traffic, and the first visit after that takes about 30–60 seconds. Before each quiz slot, do one of these:

- Open the site yourself about 2 minutes before the slot.
- Or create a free monitor at https://uptimerobot.com that requests `https://<your-app>.onrender.com/healthz` every 5 minutes. Turn it on just for event days so you don't use up the free monthly hours.

### Why it's fast on phones

All of a participant's questions load once, when the quiz page opens. The correct answers stay on the server and are never sent to the browser. After that:

- Tapping **Next** shows the next question immediately, with no network wait.
- Each answer is saved to the server in the background.
- The final submit sends every answer again, so a dropped connection can't lose one.
- Scoring and the timer are handled by the server.

## 4. Before each event

1. Log in at `/admin` with your `ADMIN_KEY`.
2. For a timed slot, set the **Quiz slots** (IST) and turn the schedule **ON**. Leave it OFF for an always-open quiz.
3. Lock the leaderboard. Reveal it when you announce the winners.
4. During and after the event, use **Download results (CSV)** and **Download accounts (CSV)** to keep a copy. Restore accepts only CSVs from this 5-question edition, so an internal 10-question export can't be mixed in by mistake.
