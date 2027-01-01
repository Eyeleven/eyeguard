"""Render the EyeGuard hardware illustrations, in local pixel coordinates."""
import sys
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw
import cv2

root = Path(__file__).parent
assets = root / 'public/assets'
(root/'.claude').mkdir(exist_ok=True)
scale = 3
w,h = 600*scale, 540*scale
y,x = np.mgrid[:h,:w].astype('float32')/scale
x -= 300
y -= 270
sn,cs = np.sin(.691),np.cos(.691)
tilt=.54
r=156
corner=32
edge=r-corner
front=(cs-sn)*edge
half=edge*(cs+sn)+corner
rng=np.random.default_rng(48)
noise=rng.normal(0,1,x.shape).astype('float32')
clip=lambda a: np.clip(a,0,1)
g=lambda a: np.exp(-a**2)

def distance(z):
    v=(y-z)/tilt
    a=np.abs(x*cs+v*sn)-edge
    b=np.abs(-x*sn+v*cs)-edge
    return np.hypot(np.maximum(a,0),np.maximum(b,0))+np.minimum(np.maximum(a,b),0)-corner

def mix(color,al):
    global pixels
    al=clip(al)[:,:,None]
    pixels*=1-al
    pixels+=al*np.asarray(color,dtype='float32')

def gray(v):
    return v[:,:,None]*[.978,.989,1]

def warp(im,points):
    a,b=im.size
    m=cv2.getAffineTransform(np.float32([[0,0],[a,0],[0,b]]), (np.float32(points)+[300,270]).astype('float32')*scale)
    return cv2.warpAffine(np.array(im),m,(w,h),flags=cv2.INTER_AREA).astype('float32')/255

def surface_logo(z,light):
    mark=Image.open(root.parents[2]/'EyeGuard-Brand-Kit/01 Logos/PNG/Aegis/EyeGuard-Aegis-Ink.png').getchannel('A')
    angle=.32
    def uv(u,v):
        return (u*np.cos(angle)-v*np.sin(angle),z+(u*np.sin(angle)+v*np.cos(angle))*tilt)
    mask=warp(mark,[uv(-69,-66),uv(69,-66),uv(-69,86)])
    mix([1,3,5],cv2.GaussianBlur(np.roll(mask,4,axis=0),(0,0),4)*.7)
    mix([100,104,105],mask)
    mix(gray((28 if light else 232)+x*.16-y*.04+noise*4),np.roll(mask,-4,axis=0))

def details(z,height):
    def panel():
        return Image.new('L',(2400,height*8))
    def proj(im,left=True):
        def pt(u,v):
            a,b=(u-150,r) if left else (r,150-u)
            return (a*cs-b*sn,z+tilt*(a*sn+b*cs)+v)
        return warp(im,[pt(0,0),pt(300,0),pt(0,height)])
    im=panel()
    d=ImageDraw.Draw(im)
    for i in range(19):
        p=8*(165+i*5)
        d.rounded_rectangle((p,8*(height/2-7),p+19,8*(height/2+7)),9,fill=255)
    mask=proj(im,False)
    mix([180,180,180],np.roll(mask,2,axis=1)*.45)
    mix([2,3,3],mask)
    im=panel()
    d=ImageDraw.Draw(im)
    for i in range(3):
        p=8*(51+i*14)
        d.ellipse((p-22,height*4-22,p+22,height*4+22),fill=255)
    led=proj(im)
    mix(neon,cv2.GaussianBlur(led,(0,0),10)*1.5)
    mix(neon+32,led)

def layer(z,thick,glass=False,top=False):
    d=distance(z)
    bottom=distance(z+thick)
    # Rounded side walls catch narrow highlights at each tangent.
    face=np.maximum(0,np.minimum(1,(x-front+20)/37))
    fres=52*g((x-front+12)/5)+18*g((x-front+5)/14)+35*g((x+half-6)/5)+31*g((x-half+3)/4)
    wall=clip(.5-np.minimum(d,bottom)*2)
    axis=y-z+x/half*tilt*front
    wall=np.where((axis>0)&(axis<thick)&(np.abs(x)<half),1,wall)
    np.maximum(opaque,wall,out=opaque)
    side=32-17*face+fres+noise*3.4+7*np.cos(x/27)+3*np.sin(x/9)
    if glass:
        mix(neon, .31*g(np.maximum(bottom,0)/23))
        bright=clip(.75+.18*np.sin(x/21)+.08*np.sin(x/7)+.047*noise)
        t=neon*(.46+bright*.63)[:,:,None]
        t+=gray(fres*1.9+75*g((bottom+3)/1.7)+45*g((d-3)/1.6)+24*g((d-12)/.9))
        mix(t,wall)
        mix([255]*3,wall*clip(.9*g((bottom+1)/.8)+.4*g((bottom+6)/.7)))
    else:
        shadow=0 if top else 1
        col=gray(side+36*g((bottom+1.9)/1.1)+19*g((bottom+4.2)/1.6)+55*g((d-1.5)/1.3))
        col+=neon*(.22*shadow*g(d/14)+.12*(1-shadow)*g(bottom/8))[:,:,None]
        mix(col,wall)
        mix([2,3,5],wall*g((bottom+3)/1.4)*.8)
    # Upper plane and polished chamfer.
    plane=clip(.5-d*2)
    if glass:
        inside=clip(.87+.12*np.sin((x-y)/39)+noise*.05)
        mix(neon*inside[:,:,None]+gray(50*g(d/7)),plane)
        mix([255]*3,g((d+1)/1.4)*.9)
        mix(neon*.34,plane*clip((y-z+70)/90)*clip((-d-5)/26)*.75)
        mix(neon,.5*g((y-z+4)/39)*plane)
    else:
        aluminum = top and file == 'sdk'
        value=(210 if aluminum else 45)-.09*x-.16*(y-z)+4*noise+10*g((x+y-z+150)/72)
        mix(gray(value),plane)
        mix(gray(130-63*np.sin(x/45)+noise*6),g(d/2.9))
        mix(gray(200-51*np.sin(x/45)+noise*6),g((d-.2)/.8))
        mix(gray(31+noise*3),g((d+2)/1.2)*.75)
        if top:
            surface_logo(z,aluminum)
            details(z,thick)
        else:
            mix(neon,plane*clip(.61-.6*clip((-d-3)/28)))
            mix([4,5,5],plane*clip(-d/35))
            mix(neon,g((d+7)/1.5)*.8)
            details(z,thick)

def transparent():
    # Remove white from the drop shadow so circuit traces sit behind the hardware.
    a=np.maximum(opaque,clip(1-pixels.min(axis=2)/255))
    rgb=255+(pixels-255)/np.maximum(.001,a[:,:,None])
    fade=clip((300-np.abs(x))/38)*clip((270-np.abs(y))/30)
    return Image.fromarray(np.uint8(np.dstack((rgb,255*a*fade)).clip(0,255)))

for file,accent in {'mcp':[161,255,35],'sdk':[160,118,255],'extension':[45,247,195]}.items():
    if len(sys.argv)>1 and file not in sys.argv[1:]:
        continue
    pixels=np.full((h,w,3),255,dtype='float32')
    opaque=np.zeros_like(x)
    neon=np.float32(accent)
    mix([32,31,42],.33*g(x/158)*g((y-129)/74)+.13*g((x-38)/197)*g((y-132)/88))
    mix([11,15,18],.36*g(np.maximum(0,distance(112))/34))
    layer(65,38)
    base=transparent()
    layer(-9,25,glass=True)
    layer(-108,44,top=True)
    image=transparent()
    image.save(assets/(file+'.webp'),quality=94)
    image.resize((600,540),Image.Resampling.LANCZOS).save(root/'.claude'/(file+'.png'))

    # A single WebP keeps all three moving layers registered and loads them together.
    frames=Image.new('RGBA',(1200,3240))
    frames.paste(base.resize((1200,1080),Image.Resampling.LANCZOS))
    for i,(z,thickness) in enumerate([(-9,25),(-108,44)],1):
        pixels.fill(255)
        opaque.fill(0)
        layer(z,thickness,glass=i==1,top=i==2)
        frames.paste(transparent().resize((1200,1080),Image.Resampling.LANCZOS),(0,i*1080))
    frames.save(assets/(file+'-layers.webp'),quality=93)
    frames.resize((540,1458),Image.Resampling.LANCZOS).save(assets/(file+'-card.webp'),quality=95)
