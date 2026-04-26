# syntax=docker/dockerfile:1

FROM node:20-alpine AS builder
WORKDIR /app

ARG VITE_DEFAULT_TREND_WINDOW=1mo
ENV VITE_DEFAULT_TREND_WINDOW=${VITE_DEFAULT_TREND_WINDOW}

COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build

FROM nginx:1.27-alpine
WORKDIR /usr/share/nginx/html

COPY --from=builder /app/dist /usr/share/nginx/html
COPY --from=builder /app/package-lock.json /app/package.json /opt/sbom/
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
