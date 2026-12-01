# --- build stage ---
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q package -DskipTests

# --- runtime stage: JRE only, non-root ---
FROM eclipse-temurin:17-jre
RUN groupadd --system aegis && useradd --system --gid aegis --no-create-home --shell /usr/sbin/nologin aegis
WORKDIR /app
COPY --from=build /src/target/aegisid.jar /app/app.jar
USER aegis
EXPOSE 8080 8081
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
