exec(open('r_s_load.py').read().split("J=[job")[0])
J=[job(n,pk,'tcp','tcp',1,'N',70,d,0) for n in('base','fix') for pk in('go','base') for d in(1,2,4)]
for i in range(0,len(J),6): print(*par(J[i:i+6]),sep='\n',flush=True)
