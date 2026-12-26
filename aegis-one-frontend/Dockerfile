FROM node:22-alpine AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:stable
ENV API_UPSTREAM=127.0.0.1:8081 TRUSTED_PROXY=127.0.0.1
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /build/dist /usr/share/nginx/html
# nginx starts without a word when its settings are empty, and then answers nothing. So the build tries them once.
RUN /docker-entrypoint.d/20-envsubst-on-templates.sh && grep -q "listen 8080" /etc/nginx/conf.d/default.conf && nginx -t && test -s /usr/share/nginx/html/index.html
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s CMD ["curl", "-fs", "-o", "/dev/null", "http://127.0.0.1:8080/icon.svg"]
