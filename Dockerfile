# Candela App - imagen para Docker local y Google Cloud Run (Firebase Hosting rewrite)
FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
COPY client-src ./client-src
RUN npm ci --include=dev && npm run build && npm prune --omit=dev
COPY . .
# Usuario sin privilegios: el lab tiene RCE "por diseño"
RUN useradd -m candela && chown -R candela:candela /app
USER candela
ENV PORT=8080
EXPOSE 8080
CMD ["node", "src/server.js"]
