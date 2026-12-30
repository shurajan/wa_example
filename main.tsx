import React, {useState} from "react"
import {createRoot} from "react-dom/client"

const bytes = (s:string) => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c=>c.charCodeAt(0))
function App(){
  const [name, setName] = useState("alice")
  const [id, setId] = useState("")
  const [key, setKey] = useState("")
  const [message, setMessage] = useState("Подтверждаю заказ №42")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(false)
  const [log, setLog] = useState<string[]>([])
  const trace = (line:string) => setLog(old => [...old,line])

  async function post(path:string, body = {}){
    trace("React → Python   POST /"+path)
    const r = await fetch("/"+path, {method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({name,...body})})
    const data = await r.json()
    if(!r.ok) throw Error(data.error)
    trace("Python → React   "+(data.result || (data.challenge ? "challenge "+data.challenge.slice(0,12)+"…" : "user ID")))
    return data
  }

  async function run(action:string){
    setBusy(true); setLog([]); setError(false)
    try{
      if(action==="user") return setId((await post("user")).id)
      const challenge = bytes((await post("begin",{message})).challenge)
      if(!key){
        trace("React → Браузер   credentials.create()")
        const c = await navigator.credentials.create({publicKey:{
          rp:{name:"WebAuthn Lab",id:"localhost"}, user:{id:new TextEncoder().encode(id),name,displayName:name},
          challenge, pubKeyCredParams:[{type:"public-key",alg:-7}],
          authenticatorSelection:{userVerification:"required"}, timeout:60000
        }}) as PublicKeyCredential
        trace("Браузер → React   ID и открытый ключ")
        await post("register",{credential:c.toJSON()})
        setKey(c.id)
      } else {
        trace("React → Браузер   credentials.get()")
        const c = await navigator.credentials.get({publicKey:{challenge,rpId:"localhost",
          allowCredentials:[{type:"public-key",id:bytes(key)}],userVerification:"required",timeout:60000
        }}) as PublicKeyCredential
        const credential = c.toJSON() as AuthenticationResponseJSON
        trace("Браузер → React   подпись ES256")
        if(action==="bad"){
          const sig = bytes(credential.response.signature)
          sig[sig.length-1] ^= 1
          credential.response.signature = btoa(String.fromCharCode(...sig))
            .replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")
          trace("React   изменён 1 бит подписи")
        }
        await post("verify",{credential,message})
      }
    }catch(e){ setError(true); trace((e as Error).message) }
    finally{ setBusy(false) }
  }
  return <main>
    <small>LOCALHOST / ES256</small><h1>WebAuthn Lab</h1>
    <div className="grid"><section>
      <label>01　Пользователь<input value={name} disabled={busy||!!id} onChange={e=>setName(e.target.value)}/></label>
      <button disabled={busy||!!id||!name.trim()} onClick={()=>run("user")}>{id?"✓ Пользователь добавлен":"Добавить пользователя"}</button>
      <h3>02　Ключ доступа</h3>
      <button disabled={busy||!id||!!key} onClick={()=>run("register")}>{key?"✓ Ключ создан":"Создать ключ"}</button>
      <label>03　Сообщение<input disabled={busy} value={message} onChange={e=>setMessage(e.target.value)}/></label>
      <button disabled={busy||!key||!message} onClick={()=>run("sign")}>Подписать и отправить</button>
      <button className="bad" disabled={busy||!key||!message} onClick={()=>run("bad")}>Отправить испорченную подпись</button>
    </section><section className="dark">
      <small>ПОСЛЕДОВАТЕЛЬНОСТЬ ЗАПРОСОВ</small>
      <article aria-live="polite">{!log.length && "Добавьте пользователя, чтобы увидеть обмен данными."}
      {log.map((line,i)=><p key={i} className={!busy&&i===log.length-1?(error?"fail":"ok"):""}>{line}</p>)}
      {busy && "Ожидание… "}</article>
      <hr/><code>challenge = SHA-256(nonce ‖ UTF-8(сообщение))</code>
      <div>Сервер создаёт одноразовый nonce. Браузер включает challenge в clientDataJSON. Аутентификатор подписывает authenticatorData ‖ SHA-256(clientDataJSON).</div>
    </section></div>
  </main>
}
createRoot(document.getElementById("root")!).render(<App/>)
