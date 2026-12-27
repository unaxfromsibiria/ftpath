use crate::utils::decode_base85;
use log::warn;
use rand;
use sha1::{Digest, Sha1};
use std::fs;
use std::sync::OnceLock;

/// Fake file names (with extensions) encoded in base85 (';' separated) so they stay out of the source text.
const NAMES_B85: &str = "
H+pGsE@Wk5J7HsNE@Wk5J7HvZVQF+>EoozKZY^|ZWo>0HWMyJIVQpkKG%amuV{&g}Z)9aIWMyJIVQ^<IWMyJIVQ_F^a&2#NE@Wk5
J7I8iE@Wk5J7I8iX>@gDWiDi8Vmo1TaAj<4E@Wk5J7IJ!b8u-gEn{zTWiDi8Vmo1UbaF0aWnw#Fb!1^<X>@rmWMyJIVRdwGZDDI=
E@Wk5J7IQVXlX5VbZKmJE@Wk5J7QsTWi4iDY-MvUWMyJIVq-33Wnw#GX>Mk1bS-mraBy#ObS`9NVmo4NbS`9NVmo4Nb!BvKZ**ub
WMyJIVsC78E@Wk5J7RKWWqM^UWMyJIVsm6=cyw}Mb#!TLb1r0MVmo4VZ*VSTWnw#Gbz)*{Wp{F6a4uwJVmo4WY-@QgWMyJIVtQ$C
GA?9gVmo7DVr6)Aa$#e1E@Wk5J7ZyTX<~16E@Wk5J7ZyVWN%|GWMyJIV`*k{Ep>EhY;!JTWnw#HX>wz1Wi4iGVP|tKb9QGgWMyJI
V{Bn=XD(!AVmo7PVQXbBWMyJIV{dG4a%3)KWnw#HZ*FsMY-KHTWps6LE@Wk5J7aHhWp#9EY;!JTWnw#HaA|KYWMyJIV{mmXV`yb#
Yh`jSWMyJIV{&h9E@Wk5J7aZlb1r0MVmoAEb7(GPWnw#IVs&#aWMyJIWMgk`W-ViEX)a`CVmoAGbaHGhbZ>8Lb1r0MVmoAIVrgM+
b#!TLb1r0MVmoAIb8B>Oa4lwOY-KHVbZKmJE@Wk5J7j5LY;R{SWMyJIWNBt*b#!TLb1r0MVmoAMb98cVEop9MZ!TnIVmoAQWp-t5
bYw1MWnw#IZE|60WG-Z7VmoAQdM#sha&vETEp%vQZDlTGWnw#IZgXv6b8#(VVRL0JWMyJIWN%|@WpXWJWiDi8VmoATYiBNGWnw#I
a$$FAZf7oJWnw#JGG=pda&KpIE@Wk5J7r`pWMyJIWol((bS`9NVmoDSV`yP+bS*M2WMyJIWprqCZ*OcaWMyJIWq4*`bS-9eb7d}M
Wnw#Jcxh%XWMyJIW?^e(a&K>RE@Wk5J7#8WaAjvMWMyJIW@&6?E@Wk5J7#HaWOa0DY;!JTWnw#KX>w&|Z+I?bWnw#KY+-b8VQVgA
Wnw#KZ*FvBZ*FF3XD(!AVmoGVa%paKWG-Z7VmoGXX=QF?Y<VqmWn*u4Wpa5gWMyJIW_5FAGcIIhVmoImD=uVZVmoJJV=iQ6VmoJK
VQej8X>KlLWnw#LWNCA2E@Wk5J7;BYV{CP0Eix`JE@Wk5J7;BYX>cuMVRT_)VRL0JWMyJIXJ~J8baP{JX>fEdWMyJIXK8XVE;21=
V{0ujE@Wk5J7;TRWG!Q1aBys8bS`9NVmoJUZ*65QZDnqCb1r0MVmoJVZ)a>}En{eMZ*65Qb97;1Y-KKFWnw#LaAz)LWnw#LaA$LE
E@Wk5J7;oXaA<aEdM;#TVmoJYZ)RpKVqtS-E@Wk5J7;rcbaZKMXLBuNWpitEZ*VPhV`yb<VRJ5IWnw#LbZas#Wo~C_Ze?>VaA|mA
b!IMPWnw#Lb!K-iWMyJIXL@OHE@Wk5J7{EZVRCIQWMyJIXl8S8a&KpIE@Wk5J7{lnbZ%j7WiDi8VmoMbZEP}hWq5QhWMyJIXmxF2
ZfSIREoozKZY^|ZWo>0HWMyJIXm?~`bYU)JWnw#Md2nuTbZK}lWMyJIX<~JAE@Wk5J85JyE@Wk5J85NQWi4c3bYU)JWnw#NX>Toa
Wo~nCaxHLjZ+LkwWMyJIX>DO=Wo=<+X=7_HWMyJIX>Mh7b#!TLb1igbY;I+AE@Wk5J85odbS`9NVmoPWaCLNHbaY{3Xf9-BVmoPW
bY*NUZE0h2Z)0y{WiDi8VmoPYWpZXNWMyJIX>f9Hb#!GiE@Wk5J85urbZKmJEpTaWXD(!AVmoPaabjU?VQyn(E@Wk5J85%oEn{zF
WpgfMWnw#OVRm6HV{dJ3Z*DGRWnw#OW^;9PX>4;YWMyJIYhhz!Z*^{Tb1iUkZ+2;9WpZ;aWMyJIYhhz_X?AIJd2L~CVP|D>WG-Z7
VmoVOWi4ZDX)SbbZ)|feWMyJIYh-0^Y-x67E@Wk5J8NZSaA9+EGA?9gVmoVPd17y2a%3%IZ*FF3XLWL6bZKvHE@Wk5J8NZmb#!TL
b1r0MVmoVTZ!TnIVmoVXZ)7fHWnw#PaA9L>VP|D*VRdd}Xk~J7ZEP-NWnw#PaA9(EcrIjRVmoVcb#q~4WpXZLWnw#PcVT&KVQyqC
WMOn+E@Wk5J8WTYXLVs`Wi4=FV{0vCZZ2eHVmoYQb8{|aWnw#QX<}hDGA%GJH!d_TWMyJIY-wU)VsmUVFfuYQHZn7GHZ(3|Wnw#Q
X<}hxV{dhCbaO3dY-wUJE@Wk5J8WrUVPkADE@Wk5J8WrUVP#`5E@Wk5J8WrUVQpkHE@Wk5J8WrUVQ(}pWMyJIY-wU)aByLAZEtch
E@Wk5J8WrUVQ_GBbaG{3Z8a`rWnw#QX<}h=V`yo1Wic~!HZ(3|Wnw#QX<}h=X<}kBG%YZ6HZ(3|Wnw#QX<}h=aA9L>GITaHE@Wk5
J8WrUVRLVFZe%iaHZ(3|Wnw#QX<}h>b2%<#Wnw#QX<}h>baHQPWpr|RFmyIFE@Wk5J8WrUVRT`0ZDDeBG%jRiVmoYUVqtV^ZEY<v
E;cPOb~P?!Wnw#QX<}h?Z83B<G%jRiVmoYUVqtV|aBpmHXL&MoHZ(3|Wnw#QX<}h?baF8+WMyJIY-wU)b!2CCX*F~<G%jRiVmoYU
VqtY;ada|tHZ(3|Wnw#QX<}h@bZBL6EpuUWY%OqQa%?VSWnw#QX<}h^V=*&1G%YYLWMyJIY-wU)c4TFCX=7zJFfL?eVmoYUVqtb>
Z*py6bT%+9WMyJIY-wU)c6D@VY&AG8WMyJIY-wU*GA%JKWMyJIY-wU*VPb48FfK7IFfL?eVmoYUVq$Dzb2BbvWnw#QX<}k*Z)0m@
Wp*<zWMyJIY-wU*Y;|RHZ*O#HGcIIhVmoYUVq$M^b960aWp*xPWnw#QX<}k>VRL12Z!K+QWNBeDEio=+Wnw#QX<}k>Z***FF)n0f
VmoYUVq$Y-FfL?eVmoYUVq$r8WpinIWic*fWnw#QX<}nGE@Wk5J8WrUV_{=qa%3<rWMyJIY-wU+VQF%2ZEY<vE-^MOF)n0fVmoYU
Vq;-#Wo#`mE;21PG;}sJE@Wk5J8WrUV_|SIE@Wk5J8WrUV_|Y>VsCXYE@Wk5J8WrUV`DKbFfL?eVmoYUVq;`vVlpmdWnw#QX<}n!
aA9&`Zf|K}FfL?eVmoYUVq;`<H7;ajVmoYUVq<4%EpTluaAk6AE@Wk5J8WrUV`yP*aBN{|ZY?k_F)}SME@Wk5J8WrUV`y(|ZEs{X
E@Wk5J8WrUV`*+~VQp`2Eo5bLYjkgLG%jRiVmoYUVq<D^Z*DOzWMyJIY-wU+Y;SI5EpTOWY%XMFVmoYUVq<J|baZ8MEio=IEif)*
Wnw#QX<}n<XKXSsE@Wk5J8WrUV{dG4a%3_tWMyJIY-wU+Z*47Qa&j^*WMyJIY-wU+a$#d@GA?9gVmoYUVq<c7aCCEJbaiksGA?9g
VmoYUVq<k>GA?9gVmoYUVq<l1b7pC5bY*gLGITaHE@Wk5J8WrUV|8+DG;}sJE@Wk5J8WrUV|Qs}XJvFWE@Wk5J8WrUWMOn+Eo60V
a4m3Ua%?VSWnw#QX<}qyb}?i(E@Wk5J8WrUWMVZgGjujIE@Wk5J8WrUWMXx5ZDnqCEoW?LVl*yfWnw#QX<}q!VK6RaWnw#QX<}q$
GB!0WFfL?eVmoYUVq|4vb!TaAW^ZIMbT%|DWMyJIY-wU-Wo0cfE-)=LE@Wk5J8WrUWMy`3VQ_F|axpG2GA=PLWMyJIY-wU-YIb#O
X<~9^GBGY>Wnw#QX<}q;a$#v?F)lDJFfMXqF*Yt_Wnw#QX<}q=bYpLBW-u;fWnw#QX<}q>YiBKRWpZpTWMyJIY-wU-b!&8CaAh(u
H!fslVmoYUVq|t=aC2!fFfL?eVmoYUVq|t?ZeeybE@Wk5J8WrUWOp%iHZ(3|Wnw#QX<}t!VPk7$Ze%SnE;21KF?2RGE@Wk5J8WrU
Wnyn{Yb`M@GA%MObT%|DWMyJIY-wU;V_|G9GA=MJGcIIhVmoYUVr67ubYU%HVQeijE-)=JbT%|DWMyJIY-wU;WMOn+b7gXNWpZ_C
Eio=KEi`mCG%jRiVmoYUVr6D&VsCGBF?2RGE@Wk5J8WrUWoK+LE@Wk5J8WrUWo~0=VQzFSGA%MLWMyJIY-wU;Z*(v&WMyJIY-wU;
aCKrZE@Wk5J8WrUWpZX=F)n0fVmoYUVr6r1WnpVAZf7wrWMyJIY-wU;bZ>5XWos=kE-@`JE@Wk5J8WrUWp-p`b}}wxWnw#QX<}t~
Wo>Y2I4)#mVmoYUVr6(~b}}t8H!fslVmoYUVr6)AGG=o!bT%|DWMyJIY-wU;cyx7iX>4;XWMyz=Ze(*UaAk6AE@Wk5J8WrUW?^e(
a&K>RE@Wk5J8WrUW@Be*FmyIFE@Wk5J8WrUW@L0RE@Wk5J8WrUW@c@0WoL9~b!}p9VQFk-ax``|E@Wk5J8WrUW@%(^GA%JKWMyJI
Y-wU<Y+++7D={!GWMyJIY-wU<Y+-b8VQVlhWMyJIY-wU<Y;<ceE;DpCG%jRiVmoYUVrFk{bS+_KZ7pzRa%?VSWnw#QX<}w?ZggdC
V=*pdWnw#QX<}w_Wo2P-ba*f>WMyJIY-wU<a%E+7d2nSmE@Wk5J8WrUW^!p_X=G_IE@Wk5J8WrUW_5FAGc7YNWMyJIY-wU<d17HO
bT%|DWMyJIY-wU=VQpn?Z)9aKE@Wk5J8WrUXJK}1GA?9gVmoYUVrOG9E@Wk5J8WrUXJczEF)c7IWMyJIY-wU=V{&<LbTTk5WMyJI
Y-wU=WMOPAWMy_PWMyJIY-wU=WMXYLbT%|DWMyJIY-wU=WNC10b#pFcWnw#QX<}z(Wi2o+I4v?RWMyJIY-wU=Wp86_b!9CwEif)*
Wnw#QX<}z(Z*whVWp*xPWnw#QX<}z(cxiSrEix`-Wnw#QX<}z-W;ZTmWnw#QX<}z-a%FIDb7^#Ma(OK=E-)=IE@Wk5J8WrUXKZ0`
X)SGKb73xIWnw#QX<}z=X<{vKWpZpTWMyJIY-wU=Y;`d$ZDn&|E@Wk5J8WrUXKZ*dE@Wk5J8WrUXKipXFfL?eVmoYUVrOn|ZDlQF
WpitEZ*VO$Eiy24HZ(3|Wnw#QX<}z?b#!cVGca^EG%jRiVmoYUVrOq{a4{}qWnw#QX<}z^XKiIMF?2RGE@Wk5J8WrUXK-k5bZ;^(
Hgq;LE@Wk5J8WrUXK-yYE@Wk5J8WrUXK-?FW^QLNE@Wk5J8WrUXL4b1XlZn1GA%PMWMyJIY-wU=b1^V3WMyJIY-wU=b8Ip<E@Wk5
J8WrUXLD^aE@Wk5J8WrUXLE36Y-}wtEix`-Wnw#QX<}z{b7XKWF)lVOFfL?eVmoYUVrO(~Ei^4LE@Wk5J8WrUXLM_GZ*_8GWp-(0
cP%t6FfL?eVmoYUVrO)7En;bIE@Wk5J8WrUXLV#{b}cb3FfA}HWMyJIY-wU=b#r1eE@Wk5J8WrUXLe&YE@Wk5J8WrUXLfLMGA?9g
VmoYUVrO`8b24-`G%jRiVmoYUVrXG<W@2@EdN5)xWMyJIY-wU>Woc$HE@Wk5J8WrUXm4kCWo2YGbT%|DWMyJIY-wU>bZu-cW^ZzB
EpTOWY%XMFVmoYUVrX@4b8uyBY%MV^H!UzOWMyJIY-wU>cWiHCF*Pn^Wnw#QX<}%3aA;+2FfL?eVmoYUVrgP^b1gA0FfBDMWMyJI
Y-wU?V_|GFbT%|DWMyJIY-wU?V|6z)E@Wk5J8WrUX=H9OGA?9gVmoYUVrgY%Wic{1G%Yi9HZ(3|Wnw#QX<}(=b1g6~Gc_(`Wnw#Q
X<}(@VRUFMGc7SKGC6cMG%jRiVmoYUVrgz<X)R=7bYU)JWnw#QX<}(^WNBk;X=QG7F)n0fVmoYUVrgz^XfZBiWnw#QX<}(^b98WF
bYo~OF)lDIGA?9gVmoYUVrg(RbYn6uWMyJIY-wU?aC9;*WMyJIY-wU?b8Ip*E@Wk5J8WrUX>)I8b2fA~G%jRiVmoYUVrh3XFmyIF
E@Wk5J8WrUYGGq*Eoxz7Yh*GlFfL?eVmoYUVrpV(XD}{gWnw#QX<}+{WoI}pWMyJIY-wU@b1iCdb!BpSE@Wk5J8WrUYIARHV{mXX
H7;ajVmoYUVrqDDFmyIFE@Wk5J8WrUYhhz!Z*^{Tb22VuWnw#QX<}<+Wn*u0VRUJ4ZgVm%HFh;FWMyJIY-wU^WqD$0Ze(S0Ei*1K
Eif)*Wnw#QX<}<;HFI?}E@Wk5J8WrUYi(>TWMy_PWMyJIY-wU^ZERz2ZgypEX=QF>WifO%G%jRiVmoYUVry+|Wo~C_Ze=laHZ(3|
Wnw#QX<}<_Y<P2IF?2RGE@Wk5J8WrUYj9z7Xme#@HZEjkVmoYUVrz3^VK^>iWnw#QX<}=4Z*psMaA9L*H7zwRWMyJIY-wU_VQy!1
VP`QeWMyJIY-wU_VrFM^VlXabWnw#QX<}?+ZF4d$GA?9gVmoYUVr*n#a564rWnw#QX<}?;aC9{;WMyJIY-wU_X=iA3WNj^HZ(?d?
V{|PsEif)*Wnw#QX<}??a$_xHY-wd~bTD)_G%jRiVmoYUVr*?>VlXabWnw#QX<}?|b!l@lFfL?eVmoYUVr+48Eio-HE@Wk5J8WrU
Y;$35FfL?eVmoYUVr+C|Y&R}sWnw#QX<}@4Z8BqRWHK%=GcIIhVmoYUVr+UeEio=+Wnw#QX<}@8Z!#@1E@Wk5J8WrUZDD6=V=;6#
G%jRiVmoYUVr^k(X=7`5VQyqCHZE~7HZ3=FHZ(3|Wnw#QX<}_*Ze?_IWi2o+GA%GJWMyJIY-wU`VRU78Wnpw^WpXieHZ(3|Wnw#Q
X<}_*cx`EJWMpD6E@Wk5J8WrUZDMI{EoW?LVl*yfWnw#QX<}_<WNBe(Zf0*Vb~P?!Wnw#QX<}_=crh+yWnw#QX<}_@V{&h3baZfJ
F*0;EG%jRiVmoYUVr^+|X?kgJF?2RGE@Wk5J8WrUZESQmE@Wk5J8WrUZEbTfE@Wk5J8WrUZEkEZE@Wk5J8WrUZEtRGEom`0ZZs}1
En{hHE@Wk5J8WrUZEtpIbT}?#Wnw#QX<}_~Gi+gPWiT#eWnw#QX<}_~V`ODxHZEjkVmoYUVr_6{ayBkxWnw#QX<}_~Y-M;dEix`K
EiiO8G%jRiVmoYUVr_G0a$#_2Eif%HE@Wk5J8WrUZF6vSVl6N(F)cAJWMyJIY-wU`bZ|LzHZ(3|Wnw#QX<}`4YI8F#WMyJIY-wU`
cVTxeFfKDKGcIIhVmoYUVr_YIZ)RaJE@Wk5J8WrUZFzKPWpgbtE;21JE@Wk5J8WrUZeewFX>4_KEoFFgWo~n6Z*DX$WMyJIY-wU{
V|8+KWpj5nE@Wk5J8WrUZe(yUE@Wk5J8WrUZe?$7GB<QKG%jRiVmoYUVs2%0V`OG6WMy_PWMyJIY-wU{Wpr?2Z80%)HZ(3|Wnw#Q
X<}|=baZTGICM5NE@Wk5J8WrUZf0&}bZlvEYcMWkWnw#QX<}|>b7^F4VQ?`nWMyJIY-wU{W^`_BF)=P=Wnw#QX<}|^V`VWgE@Wk5
J8WrUZf!6wWMyJIY-wU{Z*pxhbT%|DWMyJIY-wU{Z+2lVFfK7REiiO8G%jRiVmoYUVs3MAax^YvWnw#QX<}}4W^*kwXE-@@HZ(3|
Wnw#QX<}}6X=G_(EoW>kH8?OXWMyJIY-wU|VrpYFE@Wk5J8WrUZ)9R)V{$SsWMyJIY-wU|WM*e&ZY?k_F)cAJWMyJIY-wU|XJ;@j
WMyJIY-wU|aAj^`Y%wlmWnw#QX<~11Wo~13Ep2QxFgA2HG%jRiVmoYUVsCI|Zf9&TE@Wk5J8WrUZ*XO9YH%_wH!fslVmoYUVsCI|
Zf<EZEif)*Wnw#QX<~11b#rEEY-KPmWMyJIY-wU|a${j`X<;%hGcIIhVmoYUVsCS4Zf0*SY%wryE@Wk5J8WrUZ*z2VWo0cfEio=+
Wnw#QX<~3;V{2h&Wov14EoW?LVlpi;I4)#mVmoYUVsK$?FlR1gWnw#QX<~3;Zf9>}VQF%2Eio=IEif)*Wnw#QX<~3;Zf9?8Z7ne_
G%Yc9H7;ajVmoYUVsK$_WpXhtWMyJIY-wU}VRUG4Y+-IRE@Wk5J8WrUaARS0WNB|OE@Wk5J8WrUaARp<V`F7=b1*JsWnw#QX<~3=
b7O32bY(FvWMyJIY-wU}WpZpaE;BfEHZ(3|Wnw#QX<~3@Z8R=qWnw#QX<~3_Z)9P1Ei*1KEif)*Wnw#QX<~3_Z*FgHEo?C`ZZ2eH
VmoYUVsL42Wp`<EWi2o+Gc9Cgb}nRPVmoYUVsL9?b1^Y3Xk~10WpXieHZ(3|Wnw#QX<~3}VPj=tZ!<GEE@Wk5J8WrUaBO*PZ*_EN
H7;ajVmoYUVsLF`ZEs>~F)n0fVmoYUVsLL`Yh`qEaA;|6crz|!Wnw#QX<~41aBys8axpVBE@Wk5J8WrUaBp&SVRd9_Z!#`qWnw#Q
X<~41a&&WTW-xR%G%jRiVmoYUVsLO|GA?9gVmoYUVsLVAV=^r;E@Wk5J8WrUaB^>SZ(?<3En_h*WMyJIY-wU}b8IzqHZ(3|Wnw#Q
X<~47XK8qCY%z8<E@Wk5J8WrUaCdQaVQgu1c`+_zWnw#QX<~6>VJ&fVH7znOWMyJIY-wU~XmxCCV{mXdE-)@+Wnw#QX<~70Z(?b1
Z)0m^bTTevWnw#QX<~75Wo~0{WMwoiWMyJIY-wU~bTx5pY&9-qWnw#QX<~9=Vq$4@ZE-X%WMyJIY-wV0VQ_SBaxyJ2E@Wk5J8WrU
a$$3EVQe#WHZ(3|Wnw#QX<~9=cQP|{HZ(3|Wnw#QX<~9@VK6RaWnw#QX<~9@ZDC_=F?2RGE@Wk5J8WrUa%Ev;Y-w&~ICM5NE@Wk5
J8WrUa%FF3W@%$(En{J9V=iQ6VmoYUVsd43bS*J1FfA}HWMyJIY-wV0Xkl|`FfL?eVmoYUVsdG7bTlqxWnw#QX<~A7c4smzGA?9g
VmoYUVsdnCa4{}qWnw#QX<~A9Vq#@-VqtD%GA?9gVmoYUVsl|`Wic*fWnw#QX<~C?V=*pdWnw#QX<~C^Y%(n}E-)=HE@Wk5J8WrU
b7f<4WpphuEif)*Wnw#QX<~C_ZDDR<XJs-jWMyJIY-wV1WpHn7GA?9gVmoYUVsmD4VQpnGE@Wk5J8WrUb7*05aCvohFfL?eVmoYU
VsmJ3b#yZ>WMyJIY-wV1X=HG0VR>e7HZEjkVmoYUVsmL{Zf|Zaadb5;F)n0fVmoYUVsmU^Zf7zsWMyJIY-wV1Z8k1sWnw#QX<~D2
Vq<J+Wo~pZE@Wk5J8WrUb8ca9aCtFyH7;ajVmoYUVsma}X>T_!FfL?eVmoYUVsmd}Yh`pRD={u)Wnw#QX<~D4ZfRpME@Wk5J8WrU
b8mHSWOQ$JV`wohWMyJIY-wV1Z*_8GWi4oFXJ~9`XJ~XZbT%|DWMyJIY-wV1Z+LPrE@Wk5J8WrUb8um9WOHybbT%|DWMyJIY-wV1
aA9<5VQgu1WjJ&;G%jRiVmoYUVsmh1Wn*Y$GA?9gVmoYUVsmh1Wq4$Ba4{}qWnw#QX<~D5X=7zAb7gXNWpXhtWMyJIY-wV1adlyH
Xl8YDWiT#eWnw#QX<~D7bTKY9EoW|ZbZm1jWMyJIY-wV1b22VuWnw#QX<~D8Y%_E=G%jRiVmoYUVsmt4V=F5*E@Wk5J8WrUb97~G
ZDn#WWG-Z7VmoYUVsmwAbY*jJVRCb2V{dL|X=gVsWMyJIY-wV1c64EOF=cLJF=R0=WMyJIY-wV1cXMN5Y-KktWMyJIY-wV1dNM9#
Wnw#QX<~F?Y;131GA?9gVmoYUVsv6+F)}V>Wnw#QX<~F@Vr^k;Y;R*SE@Wk5J8WrUbYpE{Y;131Ep2ITX>DO_G;}sJE@Wk5J8WrU
bY)>}WMgz}FfL?eVmoYUVsvG8Wo~pZbT%|DWMyJIY-wV2XklqEE@Wk5J8WrUbZKQRX?SR1b7(DaWpZpTWMyJIY-wV2X=Y}4cs4F%
Wnw#QX<~F~ZDo3IZe?v@a4{}qWnw#QX<~F~Zh3fZY%(n|FfL?eVmoYUVsvXbE;cS?Wnw#QX<~G5bY*QVaBOg4a&u*JF*q({Wnw#Q
X<~G8VPj=wc4cmKF)n0fVmoYUVsvvbbT%|DWMyJIY-wV2b8u-fE@Wk5J8WrUba!uTVQpnFE@Wk5J8WrUbz^8@a%5$6FfL?eVmoYU
Vs&I@a%Ev;FfL?eVmoYUVs&h0X?1flE;n>GG%jRiVmoYUVs&m}Z*^{DI4)#mVmoYUVs&n5b98cPZf7+vWMyJIY-wV3ZgXg9Wo%?H
E@Wk5J8WrUb#QKQF*kHJG%jRiVmoYUVs&z3bvSf3G%jRiVmoYUVs&z9Zf7zsWMyJIY-wV3b7CzqE-)=HE@Wk5J8WrUb#r2JWn^h`
Xm4|LF?2RGE@Wk5J8WrUb#-ZEF)n0fVmoYUVs<oaEiiO8G%jRiVmoYUVs>F|a4l$Wb98fLYcqB=E@Wk5J8WrUc4=gDbYWsKE-@}-
Wnw#QX<~M1a&#~*WMyJIY-wV4X>)a9Y%MS@G%YYLWMyJIY-wV4Y-3|@a%DL#WMyJIY-wV4Z!KYAV`Xk*FfL?eVmoYUVs>wAb!}xW
Yh`&cE@Wk5J8WrUc5iZGX>(<6V=^veWnw#QX<~M8Y%(rnWnw#QX<~MCWi2u;IWa9TE@Wk5J8WrUcVT01Z8<JvWnw#QX<~O_d2C^B
WG!W9Y%wlmWnw#QX<~O{b2u(!Wnw#QX<~O}Vryx1XLM^VHZCwNG%jRiVmoYUVs~X?aAaj;Z)9b1GcIIhVmoYUVs~X?aBX#XGcIIh
VmoYUVs~k7WiDi8VmoYUVs~w3Eif)JEjKP?Wnw#QX<~P7V{0ulEif)*Wnw#QX<~P9WGyf*F)%GLFfL?eVmoYUVs~(JEif)LEi^7<
Wnw#QX<~PGcP(&ba%?VSWnw#QX<~PHXLM^bE;21KbT%|DWMyJIY-wV6VQ^_-ZZj}0WMyJIY-wV6VRUj~V{2t{GA?9gVmoYUVt8S9
H!fslVmoYUVt8Y3ZE$aMX>?^VE@Wk5J8WrUcw=^SFfL?eVmoYUVt8a{b#!TLb7En0Wn^h`F)lDJF)n0fVmoYUVt8b4GcIIhVmoYU
Vt8eEbT%$zWnw#QX<~S0Z*FulE@Wk5J8WrUcxg5+WMyJIY-wV6Yhq(>ZEbIEFfL?eVmoYUVt8v}a%E>}b98cfFfL?eVmoYUVt8$A
GA?9gVmoYUVt8$Ab7f;ObT%|DWMyJIY-wV6ZFO}qE@Wk5J8WrUcyMhrE@Wk5J8WrUcyeKGWO6btWMyJIY-wV6a%Ev;WpZ|DWp^_!
WMyJIY-wV6a%FQdE@Wk5J8WrUcynxYF)lGKWMyJIY-wV6bT)K0G%jRiVmoYUVt90ObT%$zWnw#QX<~SGX=Gz>a%D6wWMyJIY-wV6
cxE^@c5N{(WMyJIY-wV7VQOqLE@Wk5J8WrUd1PgBGA=N5HZ(3|Wnw#QX<~XaEi^7<Wnw#QX<~Y1ZZLE<G%jRiVmoYUVtQ$CG;}sJ
E@Wk5J8WrUdTntvE@Wk5J8WrUdUj%IFmyIFE@Wk5J8WrZXmn(4E@Wk5J8Wrgb$D%QZgeecWqERGZf7oJWnw#QZ7p+UZgX#Pb1r0M
VmoYaV_|G%b1r0MVmoYaXL4_JVRU6KWMyJIY;Y}eZ)|pDE@Wk5J8W}kcP?aQVmoYfZ!KhLb75j^Wn?XEX>)WgWMyJIY<6ujE@Wk5
J8fZSX=5&AWnw#RVQXbBWMyJIZDDS3VP|D?E@Wk5J8fZfWi4%GZgq1mWMyJIZDTHEWnw#RWMy_^bZjnUWnw#RWn^h#X>Mk3E@Wk5
J8fliVJ&rZX>4;YWMyJIZDn*}V`+4GE@Wk5J8fxhbYfv+YjtogWMyJIZE0?FWO8YCWpZ;aWMyJIZE0?FY;R*>Y-KKFWnw#RX>N3K
WpHnDbS`9NVmobVZgg{WX=7_HWMyJIZE0?Fb9r-gWo<5GWnw#RX>N3PWo%<_ZDlTGWnw#RZ)<gQX>2ZJWnw#RZ*^{TE@Wk5J8g4g
Z*6dLWpi^bWMyJIZFFyMY;!JTWnw#Rb!KL1ZZ2eHVmoblbZBLBEpl}(WMyJIZeewFX>4_KEo5PIVJ>84VmoeSZEr4QWnw#SWppic
Z*OdKE@Wk5J8orkV_|eHZ*XO9Vsm6JWMyJIZe?_EY+-IKXJu|>a$$6DaxP?LVmoeSbaZTGEo5bOE@Wk5J8orkcW-iQWG!TAb8umF
V`yb^E@Wk5J8oulVPb4$b1r0MVmoejX=G_(EpT#aZDlTGWnw#TV{9#HV`MFCX<~11Wo~0^F)n0fVmoheWo~L@Yb`P{EoyRQE@Wk5
J8y7hZgX>JEn{qHWo~pXWMyJIZ*XO9c5rSkWMyJIZ*pT{E@Wk5J8yGoZf0*SWMVF4Wnw#UH+pGsE@Wk5J8)reX>xUQEoozKZY^|Z
Wo>0HWMyJIaA9+EcVsSPWnw#UVRU0?b#!TLb1r0MVmokSX?1jIY;!JTWnw#UWpZpTWMyJIaA{|HE@Wk5J8)@mWp`<EWiDi8Vmoka
Wq4&{E@Wk5J8)}fV{dL|E@Wk5J8*1oV_|e<E@Wk5J8*3+b#!TLb1r0MVmokeY-?$BWG-Z7Vmokeb985NWpi<CEn{qHWo~pXWMyJI
aBp{Ia&2dAbS+|Gb7d}MWnw#UaCC4jY-w(FcrIjRVmokhZ)0$CE@Wk5J8*MtX>(&PWMyJIaCK~RWnpz>X>TocbZKmJE@Wk5J8@-g
buD#sWpXZLWnw#VbT%z_VR>v}Ze%WGWnw#VbaZlIZgXs5bZKvHb2Tk&F)(f}WMyJIa%5q2WiDi8VmoqWX>(<AW^-_IZ)bBZWMyJI
a%O93Y-}!MWnw#WaARU=Ze%WGWnw#Wb9ruKE@Wk5J92buX>=}RWnw#XVQytDb#!TLb1r0MVmotVa%E+1EplaZZ)|mRX>V>VWq5RQ
VJ>84VmotXVQ6o1b7d}MWnw#XWn?a7Wnw#XWpi_BZ*DDZX=id_bZKvHE@Wk5J9B7Za%E&KZE0;~Eop9MZ!TnIVmotbXKrt9EpTjg
XK8LNZ(((GXfiHjWnw#XX>D+9WpiV4Wo2%1Wn*u0WMy(LWMyJIb8TW{Y-wd~bS`9NVmothZf<3CEpTjgXK8M8E@Wk5J9BS!a${vJ
Wq5RQVPkY}axP?LVmotjbzyU8W^*lcZ*OdKE@Wk5J9BevEn{VJbS`9NVmotma$#d-E@Wk5J9BkpZ!TnIVmotpX>?;~WpZzCEn{zP
baHQOE@Wk5J9Bw+Y-w(FcrIjRVmotrb97~GWG-Z7Vmotrb9QNNX>=`hbZKmJE@Wk5J9J@kE@Wk5J9J}kWOZ$DE@Wk5J9KDea&2L3
WG-Z7Vmowbb#7#3a$;$6WG-Z7VmowcZDlTGWnw#YX>Dh1Hf>@pb8mHSWM*$}bS`9NVmowhW^`~aWMyJIbZ~7gb!26BE@Wk5J9Khk
ZgXvEb8~5LZZ2eHVmowocxQEKbYXHXWMyJIbz*gHbagFlZ*FfcWMyJIb!26BE@Wk5J9TDvE@Wk5J9TbvEo^CGb1iUkX?9_BWiDi8
VmozibY*xhWMyJIb#P>1bY(4RZe?_2E@Wk5J9TnpE@Wk5J9TqnE@@<QE@Wk5J9Tqnb#!TLb1r0MVmozoX>2WQX>N6RE@Wk5J9c3$
WO8YCWpXWHY-}!MWnw#aWN=}1Eo5?Oc4cxcVQg$JWMyJIc4=)bbZKsRE@Wk5J9cSubZKsLbS`9NVmo$hV=iQ6Vmo(XZDn$4V_|MC
WMyJIcVcpBbZK*FE@Wk5J9lMba4m3Ycw%*CEo^ULWMy(LWMyJIcW7yFbYW?1E@Wk5J9lYvWoLC^a%3)KWnw#bX>w(7Y;|p7WpXZL
Wnw#baA9+GaBysCV_|M|E@Wk5J9uGma4mCrZDMb1X=5#EV{dMAE@Wk5J9uGrbZ9PQWnw#cVrg`3VQ_OUWMyJIcw=^SE@Wk5J9uPo
bS`9NVmo+dZ*FvREn;DFWiDi8Vmo+gZfSHbWMyJIcxz%UWMOn+E@Wk5J9uw$XD(!AVmo+nY+-I?bS`9NVmo+qWo#~FWnw#cbaG*C
b1h_Lb}nRPVmo+uVR>v}Ze%WGWnw#cdM$NyX>4;YWMyJId0}p3Wq2)Oa&LEYWpXWZbYWs_WiDi8Vmo<dY;Z1QWnw#eWo~J7c`jsS
Vmo?lX<{*FE@Wk5J9=|;WG-Z7Vg
";

/// Split a names collection by ';' and newlines; trims entries, drops empties.
pub fn parse_collection(content: &str) -> Vec<String> {
    content.split(
        |c| matches!(c, ';' | '\n' | '\r')
    ).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

/// Default collection decoded from NAMES_B85.
fn default_names() -> Vec<String> {
    let compact: String = NAMES_B85.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = decode_base85(&compact).expect("NAMES_B85 must be valid base85");
    let text = String::from_utf8(bytes).expect("NAMES_B85 must be utf-8");
    parse_collection(&text)
}

/// Fake file names: built-in collection, replaced by a user file when configured.
static PACKAGE_NAMES: OnceLock<Vec<String>> = OnceLock::new();

pub fn package_names() -> &'static [String] {
    PACKAGE_NAMES.get_or_init(default_names)
}

/// Read a user collection file; None when missing, unreadable or empty.
pub fn read_collection_file(path: &str) -> Option<Vec<String>> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) => {
            warn!("Failed to read names collection file '{}': {}", path, err);
            return None;
        },
    };
    if content.trim().is_empty() {
        return None;
    }
    let names = parse_collection(&content);
    if names.is_empty() { None } else { Some(names) }
}

/// Replace the built-in collection from a file (NAMES_COLLECTION_FILE); true when applied.
pub fn load_collection_file(path: &str) -> bool {
    match read_collection_file(path) {
        Some(names) => PACKAGE_NAMES.set(names).is_ok(),
        None => false,
    }
}

/// Deterministic fake file name for a transfer: sha1 of the channel parts picks from the collection.
pub fn data_name(svc_part: &str, tfr_part: &str) -> String {
    let names = package_names();
    let digest = Sha1::digest(format!("{}{}", svc_part, tfr_part).as_bytes());
    let mut hash = [0u8; 8];
    hash.copy_from_slice(&digest[..8]);
    let idx = (u64::from_le_bytes(hash) % names.len() as u64) as usize;
    names[idx].clone()
}

/// Random fake file name picked from the collection.
#[allow(dead_code)] // kept as a utility; channel streams derive names via data_name
pub fn random_name() -> String {
    let names = package_names();
    let idx = rand::random_range(0..names.len());
    names[idx].clone()
}

/// Several fake file names (draws are independent, duplicates are possible).
#[allow(dead_code)] // kept as a utility alongside random_name
pub fn random_names(count: usize) -> Vec<String> {
    (0..count).map(|_| random_name()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_random_name_from_collection() {
        for _ in 0..50 {
            let name = random_name();
            assert!(!name.is_empty(), "name must not be empty");
            assert!(package_names().iter().any(|n| *n == name), "unknown name: {}", name);
        }
    }

    #[test]
    fn test_package_list_has_no_duplicates() {
        let names = package_names();
        let unique: HashSet<&String> = names.iter().collect();
        assert_eq!(unique.len(), names.len());
        // the list must stay in the hundreds for name variety
        assert!(names.len() >= 500, "expected at least 500 names");
    }

    #[test]
    fn test_random_names_count_and_variety() {
        let names = random_names(400);
        assert_eq!(names.len(), 400);
        let unique: HashSet<String> = names.into_iter().collect();
        // with ~700 candidates a constant draw would fail this check
        assert!(unique.len() > 100, "expected varied names");
    }

    #[test]
    fn test_parse_collection_mixed_separators() {
        let names = parse_collection("alpha\nbeta;gamma\r\ndelta;;\n");
        assert_eq!(names, vec!["alpha", "beta", "gamma", "delta"]);
    }

    #[test]
    fn test_data_name_deterministic() {
        // same channel parts must yield the same name across calls (and processes)
        let a = data_name("deadbeef", "12345678");
        let b = data_name("deadbeef", "12345678");
        assert_eq!(a, b);
    }

    #[test]
    fn test_data_name_from_collection() {
        for i in 0..50 {
            let name = data_name(&format!("svc{:05x}", i), &format!("tfr{:05x}", i));
            assert!(package_names().iter().any(|n| *n == name), "unknown name: {}", name);
        }
    }

    #[test]
    fn test_data_name_variety_across_transfers() {
        let names: HashSet<String> = (0..100)
            .map(|i| data_name("deadbeef", &format!("{:08x}", i)))
            .collect();
        // with ~700 candidates a constant mapping would fail this check
        assert!(names.len() > 50, "expected varied names across transfers");
    }

    #[test]
    fn test_read_collection_file() {
        let path = format!("/tmp/ftpath_names_{}.txt", std::process::id());
        // missing or empty file keeps the built-in collection
        assert!(read_collection_file(&path).is_none());
        fs::write(&path, "one\ntwo;three\n").unwrap();
        assert_eq!(read_collection_file(&path).unwrap(), vec!["one", "two", "three"]);
        fs::write(&path, "").unwrap();
        assert!(read_collection_file(&path).is_none());
        fs::remove_file(&path).ok();
    }
}
