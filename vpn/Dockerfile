FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git ca-certificates libssl-dev libpcre2-dev libpcre3-dev \
    kmod nftables wireguard-tools iproute2 conntrack python3 python3-psycopg2
RUN git clone --depth 1 https://github.com/accel-ppp/accel-ppp.git /src \
    && cmake -S /src -B /src/build -DCMAKE_INSTALL_PREFIX=/usr \
    && make -C /src/build -j"$(nproc)" install
COPY accel-ppp.conf /etc/accel-ppp.conf
COPY sync.py /sync.py
CMD ["python3", "-u", "/sync.py"]
