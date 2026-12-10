# PYRE testbed app: a plain JDK HTTP server on Rocky Linux 9 (dnf, RPM, JVM). Lab-only.
FROM rockylinux/rockylinux:9 AS build
RUN dnf install -y --setopt=install_weak_deps=False java-17-openjdk-devel \
    && dnf clean all
WORKDIR /src
COPY App.java .
RUN javac -d /out App.java

FROM rockylinux/rockylinux:9
RUN dnf install -y --setopt=install_weak_deps=False java-17-openjdk-headless shadow-utils \
    && dnf clean all \
    && useradd --system --uid 10001 --home-dir /app app
COPY --from=build /out /app

# Declared after the dependencies so both variants share the cached layers above.
ARG PYRE_VARIANT=vulnerable
ENV PYRE_VARIANT=${PYRE_VARIANT}

WORKDIR /app
USER app
CMD ["java", "-cp", "/app", "App"]
