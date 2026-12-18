set -e
mk() { gcc -m32 -O2 -ffreestanding -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -fcf-protection=none -c "$1.c" -o "$1.o" 2>/dev/null; objcopy -O binary -j .text "$1.o" "$1.bin"; rm -f "$1.o"; echo "$1 $(stat -c %s $1.bin)"; }
cat > crc32.c <<'C'
unsigned f(const unsigned char*p,int n){unsigned c=~0u;while(n--){c^=*p++;for(int k=0;k<8;k++)c=(c>>1)^(0xEDB88320u&-(c&1));}return ~c;}
C
cat > strlen.c <<'C'
int f(const char*s){const char*p=s;while(*p)p++;return p-s;}
int g(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return *a-*b;}
C
cat > memcpy.c <<'C'
void*f(void*d,const void*s,unsigned n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
C
cat > sort.c <<'C'
void f(int*a,int n){for(int i=0;i<n;i++)for(int j=i+1;j<n;j++)if(a[j]<a[i]){int t=a[i];a[i]=a[j];a[j]=t;}}
C
cat > math.c <<'C'
unsigned f(unsigned x){unsigned r=1;for(int i=0;i<20;i++)r=r*1664525u+1013904223u+x;return r;}
int g(int a,int b){return a*a+b*b-3*a*b;}
C
cat > base64.c <<'C'
static const char T[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
void f(const unsigned char*in,int n,char*out){int i=0,o=0;while(i<n){unsigned x=in[i++]<<16;if(i<n)x|=in[i++]<<8;if(i<n)x|=in[i++];out[o++]=T[(x>>18)&63];out[o++]=T[(x>>12)&63];out[o++]=T[(x>>6)&63];out[o++]=T[x&63];}}
C
for n in crc32 strlen memcpy sort math base64; do mk $n; rm -f $n.c; done
