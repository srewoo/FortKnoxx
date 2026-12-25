# FortKnoxx frontend image.
# Build stage compiles the CRA/craco bundle; runtime stage serves it via nginx.

FROM node:20-alpine AS builder

WORKDIR /app
COPY package.json yarn.lock ./
RUN yarn install --frozen-lockfile --network-timeout 600000

COPY . .
ARG REACT_APP_BACKEND_URL=http://localhost:8000
ENV REACT_APP_BACKEND_URL=$REACT_APP_BACKEND_URL
# The Content-Security-Policy allows no inline scripts.
ENV INLINE_RUNTIME_CHUNK=false
RUN yarn build


FROM nginx:1.27-alpine AS runtime

COPY --from=builder /app/build /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
# The policy must name the API the bundle was built to call (origin only).
ARG REACT_APP_BACKEND_URL=http://localhost:8000
RUN case "$REACT_APP_BACKEND_URL" in \
      *://*) origin="$(echo "$REACT_APP_BACKEND_URL" | sed -E 's#^([a-z]+://[^/]+).*#\1#')" ;; \
      *) origin="" ;; \
    esac \
    && sed -i "s#__API_ORIGIN__#$origin#" /etc/nginx/conf.d/default.conf

EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -qO- http://localhost:3000/ >/dev/null || exit 1
