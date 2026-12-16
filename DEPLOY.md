# Deploying the web app for free

The web app is a single Streamlit script (`app/streamlit_app.py`). It needs only `requirements.txt`: no database, no secrets, no API keys. Both options below are free.

**Before you start:** push this repository to GitHub (see the release checklist in the project's final notes), and replace `OWNER` in the README with your username.

## Option A: Streamlit Community Cloud

1. Go to <https://share.streamlit.io> and sign in with GitHub.
2. Click **Create app** → **Deploy a public app from GitHub**.
3. Choose your `skillguard` repository, branch `main`, and set **Main file path** to `app/streamlit_app.py`.
4. Open **Advanced settings** and pick **Python 3.11** or newer.
5. Click **Deploy**. The first build installs `requirements.txt` and takes a couple of minutes.
6. Copy the `https://<name>.streamlit.app` URL into the **Try it online** line of `README.md`.

Good to know:

- The free tier needs a public repository (one private app is allowed per account) and puts idle apps to sleep; the first visit after a nap takes a few seconds to wake it.
- `.streamlit/config.toml` is picked up automatically: upload limit 10 MB, usage statistics off.
- To avoid loading Google Fonts in visitors' browsers, add `SKILLGUARD_OFFLINE_FONTS = "1"` under **Settings → Secrets** (secrets are exposed as environment variables) and reboot the app.

## Option B: Hugging Face Spaces

1. Sign in at <https://huggingface.co> and click **New → Space**.
2. Name it, choose **Streamlit** as the SDK, hardware **CPU basic (free)**, visibility **Public**.
3. Clone the empty Space and copy the app into it:

   ```bash
   git clone https://huggingface.co/spaces/<you>/skillguard-space
   cd skillguard-space
   SRC=../skillguard                       # path to your local skillguard checkout
   cp -r "$SRC"/app "$SRC"/src "$SRC"/assets "$SRC"/.streamlit .
   cp "$SRC"/requirements.txt "$SRC"/pyproject.toml "$SRC"/LICENSE .
   cp "$SRC"/deploy/huggingface/README.md README.md   # Space metadata (YAML header)
   git add -A && git commit -m "Deploy skillguard" && git push
   ```

4. The Space builds automatically. Open the **App** tab when it shows *Running*.

Notes:

- The `README.md` in a Space must start with a YAML header (`sdk: streamlit`, `app_file: app/streamlit_app.py`). `deploy/huggingface/README.md` has it ready.
- `sdk_version` in that header should be a Streamlit version that Hugging Face supports; if the build complains, set it to the version in `requirements.txt` or the closest one it offers.
- Free Spaces sleep after inactivity too, and wake on the next visit.

## Checking a deployment

1. Open the app, choose **Try a sample**, pick *Risky: steals credentials*, press **Scan this sample**. You should see a red **BLOCK** and findings.
2. Download the JSON report and check that it opens.
3. Upload a corrupt `.zip` (rename any text file to `bad.zip`). You should see a friendly message, not a stack trace.

## Running it yourself

```bash
pip install -r requirements.txt
streamlit run app/streamlit_app.py
```
