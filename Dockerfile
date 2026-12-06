FROM node:24-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src

ENV PORT=8787
ENV HOST=0.0.0.0
ENV DATA_DIR=/data
ENV DB_PATH=/data/licenses.sqlite

VOLUME ["/data"]
EXPOSE 8787

CMD ["node", "src/server.js"]
