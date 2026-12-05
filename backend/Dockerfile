FROM eclipse-temurin:21-jdk-alpine AS build
WORKDIR /app
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN chmod +x mvnw && ./mvnw -B -q dependency:go-offline
COPY src src
RUN ./mvnw -B -DskipTests package

FROM eclipse-temurin:21-jre-alpine AS runtime
RUN addgroup -S securescan && adduser -S -G securescan securescan \
    && mkdir -p /var/lib/securescan/quarantine \
    && chown -R securescan:securescan /var/lib/securescan \
    && chmod 700 /var/lib/securescan/quarantine

WORKDIR /app
COPY --from=build --chown=securescan:securescan /app/target/*.jar app.jar

USER securescan
EXPOSE 8080
ENV QUARANTINE_DIR=/var/lib/securescan/quarantine

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD wget -qO- http://localhost:8080/actuator/health >/dev/null || exit 1

ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=75.0", "-jar", "app.jar"]
