# TwinSight frontend — build with Vite, serve the static files with nginx and proxy /api to the backend.
FROM node:22.24.0-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build            # tsc --noEmit && vite build → dist/

FROM nginx:1.27.5-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 80
