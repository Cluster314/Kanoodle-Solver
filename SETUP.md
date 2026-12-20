# Secure account server setup

The site now uses username + password without Firebase Authentication or email. Passwords are never saved as plain text. The Worker creates a random salt and a PBKDF2-SHA-256 password hash, then stores the account record in Firestore.

## 1. Keep Firestore locked

In Firebase Console → Firestore Database → Rules, keep the rules locked so browsers cannot read or write account records directly:

```text
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

The Worker uses its private Google service-account credentials to access Firestore. Never put those credentials in `index.html` or commit them to GitHub.

## 2. Create a service account

In Google Cloud Console for the same project as Firebase (`kanoodle-solver`):

1. Open IAM & Admin → Service Accounts.
2. Create a service account named `kanoodle-worker`.
3. Give it the **Cloud Datastore User** role.
4. Open the service account, create a JSON key, and download it.
5. Keep the JSON key private. Do not send it to anyone or upload it to GitHub.

Ask a parent to help with this step if Google Cloud asks for billing or permission changes. The Worker itself can run on Cloudflare's free plan, subject to its current limits.

## 3. Create the Cloudflare Worker

1. Open Cloudflare Dashboard → Workers & Pages.
2. Create a Worker named `kanoodle-api`.
3. Open its code editor and replace the starter code with the complete contents of this repository's `worker.js`.
4. Deploy it.
5. In the Worker settings, add these **Secret** variables:

| Secret name | Value |
|---|---|
| `GCP_PROJECT_ID` | `kanoodle-solver` |
| `GCP_SERVICE_ACCOUNT_EMAIL` | The `client_email` from the downloaded JSON key |
| `GCP_PRIVATE_KEY` | The full `private_key` value from the JSON key, including BEGIN/END lines |
| `SESSION_SECRET` | A new, random secret at least 32 characters long |

Do not paste any of these secret values into chat or GitHub. Store them only in Cloudflare Worker secrets.

## 4. Connect the website

1. Copy the deployed Worker URL. It will look like `https://kanoodle-api.<your-subdomain>.workers.dev`.
2. Open `index.html` in this repository.
3. Find `PASTE_YOUR_CLOUDFLARE_WORKER_URL_HERE` and replace it with your actual Worker URL.
4. Commit the change to GitHub.
5. Wait for GitHub Pages to deploy, then hard-refresh the website with Ctrl+Shift+R.

## Firestore data

- `usernames/{username}`: username-to-account lookup.
- `accounts/{uid}`: username, random salt, and password hash. No plaintext password.
- `completedGrids/{fingerprint}`: globally shared completed grids.

The Worker checks login passwords and writes data. The website never receives the stored password hash. Account sessions expire after seven days.

## Important

- Do not reuse a password from another website.
- Do not share the service-account JSON key or Cloudflare secrets.
- Add Cloudflare rate limiting to the Worker before sharing the site widely, to slow automated login attempts.
- The grid submission functions are available as `window.kanoodleCloud.submitCompletedGrid(layout)` and `window.kanoodleCloud.findClosestGrid(layout)`. The game still needs to call the submission function when the final piece is placed.
