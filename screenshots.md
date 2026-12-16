# Retaking the screenshot

`docs/screenshot.png` is shown in the README. To replace it with a fresh capture:

1. Run the app: `streamlit run app/streamlit_app.py`.
2. Open <http://localhost:8501>, go to **Try a sample**, choose *Risky: steals credentials*, press **Scan this sample**.
3. Take a full-page capture (browser dev tools → "Capture full size screenshot") and save it as `docs/screenshot.png`.

Optional headless capture with Playwright (`pip install playwright && playwright install chromium`):

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    page = p.chromium.launch().new_page(viewport={"width": 1100, "height": 2100})
    page.goto("http://localhost:8501", wait_until="networkidle")
    page.get_by_role("tab", name="Try a sample").click()
    page.get_by_role("combobox").first.click()
    page.get_by_text("Risky: steals credentials").click()
    page.get_by_role("button", name="Scan this sample").click()
    page.wait_for_selector(".sg-stamp")
    page.wait_for_timeout(1000)
    page.screenshot(path="docs/screenshot.png")
```
