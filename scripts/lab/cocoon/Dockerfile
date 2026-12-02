FROM denoland/deno@sha256:2a5f4be5807036c982cf594ed9e1b3b6a8f8b310fb70e905d127c25a68ed97c5
WORKDIR /probe
COPY deno.lock probe.mjs oauth.mjs ./
RUN deno cache --frozen probe.mjs
ENTRYPOINT ["deno", "run", "--cached-only", "--frozen", "--allow-net=cocoon.keytog.test:443,public.cocoon.keytog.test:443,plc.keytog.test:443", "--allow-env", "--allow-sys=hostname", "--allow-read=/ca.crt,/keytog-lexicons,/fixture,/keytog-star,/tmp/star", "--allow-write=/fixture,/tmp/star", "--allow-run=/keytog-star", "--cert=/ca.crt", "/probe/probe.mjs"]
