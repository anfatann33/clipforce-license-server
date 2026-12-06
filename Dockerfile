
FROM node:24-alpine

WORKDIR /app

COPY package*.json ./

RUN npm install --omit=dev

COPY src ./src

ENV HOST=0.0.0.0
ENV DATA_DIR=/data
ENV DB_PATH=/data/licenses.sqlite

EXPOSE 8787

CMD ["node", "src/server.js"]
