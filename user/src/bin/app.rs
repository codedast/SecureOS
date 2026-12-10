#![no_std]
#![no_main]

use user::{entry, print, recv_blocking, send_bytes, yield_now};

fn show(bytes:&[u8]){let _=send_bytes(2,bytes);}
fn command(op:u8,name:&[u8],data:&[u8],response:&mut [u8;600])->usize {
    let mut request=[0u8;600];let len=2+name.len()+data.len();if len>600{return 0}
    request[0]=op;request[1]=name.len() as u8;
    request[2..2+name.len()].copy_from_slice(name);request[2+name.len()..len].copy_from_slice(data);
    loop {
        if send_bytes(0,&request[..len]).is_err(){return 0}
        let m=recv_blocking(1,response);
        if m.len>=7&&&response[1..7]==b"locked" {let _=yield_now();continue}
        return m.len
    }
}
fn run_step(label:&[u8],op:u8,name:&[u8],data:&[u8]){
    show(b"[app] ");show(label);let mut response=[0u8;600];let len=command(op,name,data,&mut response);
    if len==0{show(b": error\n")}else if response[0]==b'E'{show(b": error: ");show(&response[1..len]);show(b"\n")}else{show(b": ");show(&response[1..len]);show(b"\n")}
}
fn main(){
    let _=print(2,"[app] starting\n");
    run_step(b"ls",b'L',b"",b"");
    run_step(b"cat readme.txt",b'R',b"readme.txt",b"");
    run_step(b"cat secret.txt",b'R',b"secret.txt",b"");
    run_step(b"write readme.txt",b'W',b"readme.txt",b"hacked");
    run_step(b"rm motd.txt",b'D',b"motd.txt",b"");
    run_step(b"write app.txt",b'W',b"app.txt",b"app data");
    run_step(b"cat app.txt",b'R',b"app.txt",b"");
}
entry!(main);
