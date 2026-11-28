# ============================================================
# Stage 1: Build React frontend
# ============================================================
FROM node:20-alpine AS frontend-build

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci
COPY frontend/ .
RUN npm run build

# ============================================================
# Stage 2: Build Java fat jar
# ============================================================
FROM maven:3.9.6-eclipse-temurin-17 AS backend-build

WORKDIR /app

# Cache dependencies
COPY pom.xml .
RUN mvn dependency:go-offline -q

# Copy sources
COPY src/ src/

# Copy built frontend into backend resources
COPY --from=frontend-build /app/frontend/dist/ src/main/resources/public/

RUN mvn package -DskipTests -q

# ============================================================
# Stage 3: Slim runtime image
# ============================================================
FROM eclipse-temurin:17-jre-alpine

WORKDIR /app

# Non-root user
RUN addgroup -S dpi && adduser -S dpi -G dpi
USER dpi

COPY --from=backend-build /app/target/dpi-engine-2.0.0.jar app.jar

ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://localhost:${PORT}/api/health || exit 1

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "app.jar"]
