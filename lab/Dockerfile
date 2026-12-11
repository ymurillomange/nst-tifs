# Docker image for running the controlled NST lab.
# usage: docker build -t nstlab lab/ && docker run --rm --shm-size=1g -v "$PWD/out:/out" -e OUT=/out nstlab
FROM ubuntu:24.04
# keep compiled TLS libraries outside /lab
ENV LIBSRC=/opt/libsrc
COPY setup /lab/setup
RUN /lab/setup/install_deps.sh && rm -rf /var/lib/apt/lists/*
RUN /lab/setup/build_libraries.sh
# expose rustup/cargo installed by install_deps.sh to build_lab.sh and runtime scripts
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
COPY . /lab
RUN /lab/setup/build_lab.sh
WORKDIR /lab
CMD ["./run_lab.sh"]
