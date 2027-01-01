import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
const PORT = Number(process.env.PORT || 3000);
const UUID = (process.env.UUID || '').replace(/-/g,'').toLowerCase();
const WSPATH = process.env.WSPATH || '/ws';
const server = http.createServer((req,res)=>{
  if(req.url==='/health'||req.url==='/'){res.writeHead(200,{'content-type':'text/plain'});res.end('ok');}
  else{res.writeHead(404);res.end();}
});
function frame(op,payload){
  const len=payload.length; let head;
  if(len<126){head=Buffer.from([0x80|op,len]);}
  else if(len<65536){head=Buffer.alloc(4);head[0]=0x80|op;head[1]=126;head.writeUInt16BE(len,2);}
  else{head=Buffer.alloc(10);head[0]=0x80|op;head[1]=127;head.writeBigUInt64BE(BigInt(len),2);}
  return Buffer.concat([head,payload]);
}
server.on('upgrade',(req,socket)=>{
  const url=new URL(req.url,'http://x');
  if(url.pathname!==WSPATH||!UUID){socket.destroy();return;}
  const key=req.headers['sec-websocket-key'];
  if(!key){socket.destroy();return;}
  const accept=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
  let buf=Buffer.alloc(0), frags=[], remote=null, headerDone=false, pending=[];
  const send=b=>{if(!socket.destroyed)socket.write(frame(2,b));};
  function handleVless(data){
    if(headerDone){ if(remote)remote.write(data); else pending.push(data); return; }
    if(data.length<24)return;
    const uuid=data.subarray(1,17).toString('hex');
    if(uuid!==UUID){socket.destroy();return;}
    let off=17; const addon=data[off]; off+=1+addon;
    const cmd=data[off]; off+=1;
    if(cmd!==1){socket.destroy();return;} // TCP only
    const port=data.readUInt16BE(off); off+=2;
    const type=data[off]; off+=1; let host;
    if(type===1){host=[...data.subarray(off,off+4)].join('.');off+=4;}
    else if(type===2){const l=data[off];off+=1;host=data.subarray(off,off+l).toString();off+=l;}
    else if(type===3){const p=[];for(let i=0;i<8;i++)p.push(data.readUInt16BE(off+i*2).toString(16));host=p.join(':');off+=16;}
    else{socket.destroy();return;}
    headerDone=true;
    send(Buffer.from([data[0],0]));
    const rest=data.subarray(off);
    remote=net.connect(port,host,()=>{ if(rest.length)remote.write(rest); for(const p of pending)remote.write(p); pending=[]; });
    remote.on('data',send);
    remote.on('error',()=>socket.destroy());
    remote.on('close',()=>socket.destroy());
  }
  socket.on('data',chunk=>{
    buf=Buffer.concat([buf,chunk]);
    while(true){
      if(buf.length<2)return;
      const fin=buf[0]>>7, op=buf[0]&0x0f, masked=buf[1]>>7;
      let len=buf[1]&0x7f, off=2;
      if(len===126){if(buf.length<4)return;len=buf.readUInt16BE(2);off=4;}
      else if(len===127){if(buf.length<10)return;len=Number(buf.readBigUInt64BE(2));off=10;}
      let mask=null;
      if(masked){if(buf.length<off+4)return;mask=buf.subarray(off,off+4);off+=4;}
      if(buf.length<off+len)return;
      let payload=Buffer.from(buf.subarray(off,off+len));
      buf=buf.subarray(off+len);
      if(mask)for(let i=0;i<payload.length;i++)payload[i]^=mask[i%4];
      if(op===8){socket.destroy();return;}
      if(op===9){socket.write(frame(10,payload));continue;}
      if(op===10)continue;
      frags.push(payload);
      if(fin){const full=Buffer.concat(frags);frags=[];handleVless(full);}
    }
  });
  socket.on('error',()=>{if(remote)remote.destroy();});
  socket.on('close',()=>{if(remote)remote.destroy();});
});
server.listen(PORT,'0.0.0.0',()=>console.log('listening',PORT));
