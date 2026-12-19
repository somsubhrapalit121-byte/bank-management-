FROM gcc:14
WORKDIR /app
COPY bank.c .
COPY public ./public
RUN gcc -O2 -o bank bank.c
CMD ["sh", "-c", "./bank ${PORT:-8080} 0.0.0.0"]
