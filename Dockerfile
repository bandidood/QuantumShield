FROM ubuntu:22.04 AS builder

# Set non-interactive installation
ENV DEBIAN_FRONTEND=noninteractive

# Install build dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    ninja-build \
    git \
    wget \
    libssl-dev \
    python3 \
    python3-pip \
    astyle \
    && rm -rf /var/lib/apt/lists/*

# Build and install liboqs
WORKDIR /tmp
RUN git clone --depth 1 --branch main https://github.com/open-quantum-safe/liboqs.git && \
    cd liboqs && \
    mkdir build && cd build && \
    cmake -GNinja .. \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DBUILD_SHARED_LIBS=ON && \
    ninja && \
    ninja install && \
    ldconfig && \
    cd /tmp && rm -rf liboqs

# Copy QuantumShield source
WORKDIR /quantumshield
COPY . .

# Build QuantumShield
RUN mkdir build && cd build && \
    cmake -GNinja .. \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTS=ON \
        -DBUILD_EXAMPLES=ON \
        -DBUILD_BENCHMARKS=ON && \
    ninja && \
    ninja install && \
    ldconfig

# Install Python package
RUN pip3 install --no-cache-dir -e .

# Run tests to verify build
RUN cd build && ctest --output-on-failure

# Production stage
FROM ubuntu:22.04

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    libssl3 \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

# Copy libraries and binaries from builder
COPY --from=builder /usr/local/lib/liboqs* /usr/local/lib/
COPY --from=builder /usr/local/lib/libquantumshield* /usr/local/lib/
COPY --from=builder /usr/local/include/quantumshield /usr/local/include/quantumshield
COPY --from=builder /usr/local/include/oqs /usr/local/include/oqs

# Copy Python package
COPY --from=builder /quantumshield /quantumshield
WORKDIR /quantumshield

# Install Python package in production
RUN pip3 install --no-cache-dir -e .

# Update library cache
RUN ldconfig

# Create non-root user
RUN useradd -m -u 1000 quantumshield && \
    chown -R quantumshield:quantumshield /quantumshield

USER quantumshield

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH

# Default command
CMD ["/bin/bash"]

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import quantumshield; print('QuantumShield is healthy')" || exit 1

# Labels
LABEL maintainer="QuantumShield Contributors <contact@quantumshield.dev>"
LABEL description="Post-Quantum Cryptography Library with NIST-standardized algorithms"
LABEL version="1.0.0"
