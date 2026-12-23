# rlottie (renders the .tgs stickers of /sticker) from a pinned upstream commit: see build_rlottie.sh. Only the
# built library goes into the image below, no compiler.
FROM python:3.11-slim AS rlottie
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates cmake g++ git make && \
    rm -rf /var/lib/apt/lists/*
COPY build_rlottie.sh /tmp/
RUN sh /tmp/build_rlottie.sh /out

FROM python:3.11-slim
WORKDIR /app
RUN apt-get update && apt-get install -y git libgomp1 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# importing rembg compiles pymatting's numba kernels; done here, the first /stickernobg of a new image does not
RUN python -c "import rembg"
# the library of the wheel and its copies give way to the one built above
RUN rm -f /usr/local/lib/python3.11/site-packages/rlottie_python/librlottie.so*
COPY --from=rlottie /out/ /usr/local/lib/python3.11/site-packages/rlottie_python/
COPY . .
ENV DC_DB_DIR=/app/data
ENV DB_PATH=/app/data/bouncer.db
ENV U2NET_HOME=/app/data/u2net
ENV REMBG_HOME=/app/data/u2net
VOLUME /app/data
CMD ["python", "-u", "bot.py", "serve"]
