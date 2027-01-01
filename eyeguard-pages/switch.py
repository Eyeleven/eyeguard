"""Render the two alloy switch finishes and one movable engraved thumb."""
from pathlib import Path
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

root = Path(__file__).parent
assets = root/'public/assets'
kit = root.parents[2]
scale = 3
width, height = 640, 488
C, D, T = np.cos(.4), np.sin(.4), .745
mint = np.float32([52, 246, 194])
cold = np.float32([.96, .989, 1.03])
white = np.float32([255, 255, 255])
random = np.random.default_rng(982)


def clip(a):
    return np.clip(a, 0, 1)


def bell(a):
    return np.exp(-a*a)


def gray(a):
    return a[..., None]*cold


def rect(u,v,w,h,r):
    a,b = np.abs(u)-w+r,np.abs(v)-h+r
    return np.hypot(np.maximum(a,0),np.maximum(b,0))+np.minimum(0,np.maximum(a,b))-r


class Plane:
    def __init__(self,w,h,x0,y0):
        y,x = np.mgrid[:h*scale,:w*scale].astype('float32')/scale
        self.x,self.y = x-x0,y-y0
        self.u,self.v = C*self.x+D*self.y/T,-D*self.x+C*self.y/T
        self.alpha = np.zeros_like(x)
        self.pixel = np.zeros((*x.shape,3),dtype='float32')
        self.noise = random.standard_normal(x.shape,dtype='float32')
        self.size = w*2,h*2

    def paint(self, rgb, coverage):
        a = clip(coverage)
        self.alpha += a*(1-self.alpha)
        self.pixel += (np.asarray(rgb,dtype='float32')-self.pixel)*a[..., None]

    def sample(self,image,x,y,w,h):
        maps = np.stack(((self.u-x)/w*image.width,(self.v-y)/h*image.height),axis=2)
        return cv2.remap(np.asarray(image),maps,None,cv2.INTER_LINEAR).astype('float32')/255

    def finish(self,name):
        rgb = self.pixel/np.maximum(.0001,self.alpha[...,None])
        pixels = np.dstack((rgb,255*self.alpha)).clip(0,255).astype('uint8')
        im = Image.fromarray(pixels).resize(self.size,Image.Resampling.LANCZOS)
        im.save(assets/f'{name}.webp',quality=95,method=6)
        return im


def engraving():
    label = Image.new('L',(1250,220))
    draw = ImageDraw.Draw(label)
    font = ImageFont.truetype(str(kit/'EyeGuard-Brand-Kit/03 Design/Fonts/GeistMono-Latin.ttf'),160)
    if hasattr(font,'set_variation_by_name'):
        try:
            font.set_variation_by_name('SemiBold')
        except (ValueError,OSError):
            pass
    for i,char in enumerate('EYEGUARD'):
        draw.text((92+i*151,115),char,fill=255,font=font,anchor='mm')
    return label


def body(protected):
    p = Plane(width,height,320,206)
    x,y,u,v,n = p.x,p.y,p.u,p.v,p.noise
    light = mint if protected else np.float32([97,126,154])
    # Four separate aluminum and glass strata catch the light on their turned edges.
    for top,bottom,w,h,r,material in [(60,77,216,139,57,'foot'),(51,65,220,141,58,'glass'),
                                       (8,54,226,147,64,'silver'),(0,13,225,146,63,'cap')]:
        d = rect(u-top*D/T,v-top*C/T,w,h,r)
        b = rect(u-bottom*D/T,v-bottom*C/T,w,h,r)
        corner = C*(w-r)-D*(h-r)
        tangent = C*(w-r)+D*(h-r)+r
        plane = y-x*T*((w-r)*D-(h-r)*C)/(tangent-r)
        silhouette = np.where((plane>top)&(plane<bottom),np.abs(x)-tangent,np.minimum(d,b))
        cover = clip(.5-scale*silhouette)
        right = clip((x-corner+r*.36)/(r*1.3))
        shine = 72*bell((x-corner+19)/13)+35*bell((x-corner-2)/33)+68*bell((np.abs(x)-tangent+9)/8)
        side = 33-16*right+shine*.53+6*np.cos(x/25)+n*2.4
        if material=='glass':
            p.paint(light,.33*bell(b/12))
            color = light*(1-.27*right+.07*np.sin(x/20))[...,None]+gray(shine*.7+132*bell((b+6)/2))
        elif material=='silver':
            steel = 128-62*right+shine+29*np.sin(x/45)+n*4+2.4*np.sin(6*y)
            steel += 72*bell((b+1.9)/1.2)-57*bell((b+4)/.9)+48*bell((d-7)/1.5)
            color = gray(steel)+light*(.22*bell(b/12))[...,None]
        else:
            color = gray(side+42*bell((b+2.6)/1.3)-21*bell((b+1.3)/.5))
        p.paint(color,cover)
        if material=='cap':
            metal = 41-.073*x-.07*y+7*np.cos((x+y-60)/98)+n*3.4
            p.paint(gray(metal),clip(.5-d*scale))
            p.paint(gray(100+shine+45*np.cos(x/34)),bell(d/2.9)*cover)
            p.paint(gray(226+26*np.sin(x/40)),bell((d+.38)/.68)*cover)
            p.paint([8,11,13],.84*bell((d+2.65)/1.3))
            p.paint(gray(metal+15),.95*bell((d+5)/.8))

    # Front and right side hardware, projected onto the two vertical walls.
    front=(x+147*D)/C
    z=y-T*(front*D+147*C)
    for i in range(3):
        dist=np.hypot(front+126-i*16,z-33)
        p.paint([17,35,36],clip(5-dist))
        p.paint(light,bell(dist/9)*.65)
        p.paint(light+69,clip(3.6-dist))
    for i in range(10):
        groove=np.hypot((front-82-i*5),np.maximum(0,np.abs(z-33)-5))
        p.paint([44,51,56],clip(1.5-groove)*.76)
    side=(226*C-x)/D
    z=y-T*(D*226+C*side)
    for i in range(14):
        slit=np.hypot((side+63-i*9)/2.6,np.maximum(0,np.abs(z-33)-6)/2.2)
        p.paint([210,226,238],clip(1.92-slit)*.68)
        p.paint([10,11,14],clip(1.4-slit))
    label=p.sample(engraving(),-172,-127,119,21)
    p.paint([2,4,7],np.roll(label,scale,axis=0))
    p.paint([199,209,216],label)
    for i in range(16):
        line=rect(u-86-i*5.6,v+116,.8,5 if i%5==0 else 3, .8)
        p.paint([154,167,175],clip(.5-line*scale))
    for i in range(21):
        line=rect(u-8.5*(i-10),v-116,1,6 if i%5==0 else 3,1)
        p.paint([7,12,16],clip(.9-line))
        p.paint([115,128,136],clip(.6-line))
    for sx in [-1,1]:
        cx=u-174*sx
        cy=v-110
        dist=np.hypot(cx,cy)
        p.paint(gray(83+cy*9+n),clip(7-dist))
        p.paint([14,19,22],clip(5-dist))
        p.paint([110,120,131],clip(1.3-np.abs(cx+cy))*clip(4.5-dist))

    # Recessed switch track and reflective liner.
    track=np.hypot(np.maximum(0,np.abs(u)-100),v)-86
    p.paint(light,.14*bell(track/25))
    p.paint(gray(141+64*np.sin(x/31)+n*4),clip(9-track))
    p.paint([235,239,243],bell((track-8)/.75)*.9)
    p.paint([12,16,19],clip(5.8-track))
    p.paint(light,.64*bell((track-2.5)/.8))
    surface=light*(1+.12*np.sin((x-y+30)/57)+.013*n-.41*bell(track/9))[...,None]
    surface+=gray(35*bell((u+v+105)/98)+43*bell((track+6)/2.1))
    if not protected:
        surface*=.37
    p.paint(surface,clip(.5-track*scale))
    p.paint([6,18,20],clip(-track)*clip((9+track)/10)*clip(-v/20))
    p.paint(white,.84*bell((track+2)/.8)*clip(v/24))
    # The padlock is cut into the translucent rail. It follows the selected side.
    a=u+(102 if protected else -102)
    b=v-4
    outline=rect(a,b-10,27,21,7)
    shackle=np.abs(np.hypot(a,np.minimum(0,b+24))-17)-3.9
    shackle=np.maximum(shackle,b+11)
    if not protected:
        shackle=np.maximum(shackle,np.minimum(a,b+27))
    lock=clip(.5-np.minimum(outline,shackle)*scale)
    hole=np.minimum(np.hypot(a,b-7)-6,rect(a,b-13,2.8,8,2.5))
    lock*=clip(.5+hole*scale)
    p.paint(white,np.roll(lock,4,axis=0)*.42)
    p.paint([6,70,59] if protected else [177,190,201],lock)
    return p.finish('switch-on' if protected else 'switch-off')


def thumb():
    p=Plane(236,216,118,112)
    x,y,n=p.x,p.y,p.noise
    top=-29
    r=80
    dist=np.hypot(x,(y-top)/T)
    bottom=np.hypot(x,(y-3)/T)
    wall=clip(.5-(np.hypot(x,(y-np.clip(y,top,3))/T)-r)*scale)
    p.paint([3,8,9],.66*bell(np.maximum(0,np.hypot(x-3,(y-9)/T)-72)/17))
    shine=88*bell((x-27)/11)+53*bell((x+61)/9)
    knurl=np.cos(114*np.arcsin(np.clip(x/r,-1,1)))
    side=110+shine+26*np.cos(x/20)-.3*x+knurl*42+6*n
    p.paint(gray(side),wall)
    p.paint([12,20,24],clip(bottom-74)*wall*.87)
    p.paint(gray(160+shine),bell((bottom-75)/1.2)*wall)
    p.paint(gray(178+shine-50*np.sin(x/23)),clip(r+5-dist)*wall)
    p.paint(white,bell((dist-81)/1.1)*wall*.9)
    angle=np.arctan2((y-top)/T,x)
    brushed=195+22*np.cos(angle*2+.7)+16*np.cos(angle*6-1)+n*5
    brushed+=3*np.cos(dist*5)-.14*x-.1*y+30*bell((x+y+52)/23)
    p.paint(gray(brushed),clip(.5-(dist-r)*scale))
    p.paint(gray(179+76*np.cos(angle*3)),bell((dist-77)/2.6))
    p.paint(white,bell((dist-79)/.72))
    p.paint([52,61,64],bell((dist-73)/.74)*.7)
    p.paint(white,bell((dist-71)/.9)*.7)
    logo=Image.open(kit/'Eyeleven-Brand-Kit/01 Logos/PNG/Symbol/Eyeleven-Symbol-Ink.png').getchannel('A')
    symbol=p.sample(logo,top*D/T-53,top*C/T-35,106,70)
    p.paint(white,np.roll(symbol,5,axis=0)*.9)
    p.paint([3,7,10],symbol)
    p.paint(gray(24+.1*x+.1*y+2*n),np.roll(symbol,3,axis=0)*symbol)
    return p.finish('switch-thumb')


if __name__=='__main__':
    (root/'.claude').mkdir(exist_ok=True)
    knob=thumb()
    for state in [True,False]:
        casing=body(state)
        preview=Image.new('RGBA',casing.size,'white')
        preview.alpha_composite(casing)
        step=100 if state else -100
        preview.alpha_composite(knob,(round((202+step*C)*2),round((94+step*D*T)*2)))
        preview.resize((800,610),Image.Resampling.LANCZOS).save(root/'.claude'/f'switch-{state}.png')
