# Hugging Face Docker Space: the app listens on 7860, the port the Space
# front matter in README.md declares.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

RUN useradd --create-home --uid 1000 user
USER user
WORKDIR /home/user/app
COPY --chown=user app.py .

ENV HOST=0.0.0.0 PORT=7860 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 7860
CMD ["python", "app.py"]
