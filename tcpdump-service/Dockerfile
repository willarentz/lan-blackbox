FROM alpine:latest

RUN apk update && apk add --no-cache tcpdump

WORKDIR /pcap

ENTRYPOINT ["tcpdump"]
