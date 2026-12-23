# syntax=docker/dockerfile:1

FROM eclipse-temurin:25-jdk-jammy AS build
WORKDIR /workspace

# Copy Maven wrapper and build descriptors first to cache dependencies
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
RUN chmod +x mvnw && ./mvnw dependency:go-offline -B

# Copy source code and build the executable Spring Boot JAR
COPY src/ src/
RUN ./mvnw package -DskipTests -B

FROM eclipse-temurin:25-jre-jammy AS runtime
WORKDIR /app

# Create a non-root user and group for runtime execution
RUN groupadd --system bastion && useradd --system --gid bastion --home-dir /app --shell /usr/sbin/nologin bastion

# Copy the built fat JAR from the build stage
COPY --from=build /workspace/target/*.jar /app/bastion-gateway.jar

RUN chown -R bastion:bastion /app
USER bastion

EXPOSE 8080

ENV JAVA_OPTS="-XX:MaxRAMPercentage=75.0 -XX:+UseG1GC" \
    SPRING_PROFILES_ACTIVE="prod"

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["java", "-cp", "/app/bastion-gateway.jar", "org.springframework.boot.loader.launch.JarLauncher"]

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/bastion-gateway.jar"]