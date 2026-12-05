\\ Run with gp -fq verify.gp. A failed assertion exits with status 1.
check(v) = if(vecmin(v) != 1, print("Failed checks: ",v); quit(1));
p = 2^384 - 464289;
n = 0xffffffffffffffffffffffffffffffffffffffffffffffffb9507b9c95e5c43bdca695014908513bac3f5f316d7b5103;
E = ellinit([0,7],p);
Et = ellinit([0,-7],p);
t = ellcard(Et);
beta = 0x114bc6c1ab890315fab6e837fe1ec8a83f710d4d0a65dfb956f78f76e045481fc8fa88ce1d17ada6c968b2e31433f4e7;
lam = 0x1b6be8e4d61f4a7aa9344b2feb94c649a703326b78a7d6a79548a9be408d99259c8ad2e47e3db7e2018eedfd8bb9ffc7;
r = lift(sqrt(Mod(8,p)));
G = [Mod(1,p),Mod(min(r,p-r),p)];
A = [4455985839122158548304480817625371162995140355045618113817,-2722779631016413538474346945007139991056261296121139086270];
B = [2722779631016413538474346945007139991056261296121139086270,7178765470138572086778827762632511154051401651166757200087];
check([isprime(p),isprime(n),ellcard(E)==n,ellorder(E,G)==n]);
check([t==2*(p+1)-n,t%9==0,isprime(t/9),logint(t/9,2)+1==381]);
check([Mod(beta,p)^3==1,beta!=1,Mod(lam,n)^3==1,lam!=1,ellmul(E,G,lam)==[Mod(beta,p),G[2]]]);
check([(A[1]+lam*A[2])%n==0,(B[1]+lam*B[2])%n==0,A[1]*B[2]-A[2]*B[1]==n]);
check(vector(2,i,abs(A[i])+abs(B[i])<2^193));

p0 = 2^384 - 2^192 - 7036553;
n0 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF1232A9EB53D369B8824641EC31FA9028AB47EA7B46F762DD;
t0 = ellcard(ellinit([0,-7],p0));
check([isprime(p0),isprime(n0),ellcard(ellinit([0,7],p0))==n0]);
check([t0==2*(p0+1)-n0,t0%160329==0,isprime(t0/160329),logint(t0/160329,2)+1==367]);
print("Verified both group and twist orders and the preferred GLV constants.");
