FROM eclipse-temurin:21-jdk
WORKDIR /app

COPY src ./src
COPY data ./data
COPY db.properties.example ./db.properties.example
COPY docker-entrypoint.sh ./docker-entrypoint.sh

RUN mkdir -p lib bin && \
    curl -fsSL https://repo1.maven.org/maven2/com/mysql/mysql-connector-j/8.4.0/mysql-connector-j-8.4.0.jar -o lib/mysql-connector-j-8.4.0.jar && \
    find src -name "*.java" > /tmp/sources.txt && \
    javac -cp lib/mysql-connector-j-8.4.0.jar -d bin -sourcepath src @/tmp/sources.txt && \
    sed -i 's/\r$//' docker-entrypoint.sh && \
    chmod +x docker-entrypoint.sh

EXPOSE 4000
ENTRYPOINT ["./docker-entrypoint.sh"]
