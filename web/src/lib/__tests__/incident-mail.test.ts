import { expect, it } from "vitest";
import { mailConfig, mailRecipients } from "../incident-mail";

it("requires a valid sender, port and consistent SMTP credentials",()=>{
  const config={SMTP_HOST:"smtp.example.org",SMTP_FROM_EMAIL:"alert@example.org",SMTP_PORT:"465"};
  expect(mailConfig(config)?.secure).toBe(true);
  expect(mailConfig({...config,SMTP_PORT:"587"})?.requireTLS).toBe(true);
  expect(mailConfig({...config,SMTP_PORT:"0"})).toBeNull();
  expect(mailConfig({...config,SMTP_USER:"a"})).toBeNull();
  expect(mailConfig({...config,SMTP_FROM_EMAIL:"a@example.org\r\nBcc: b@example.org"})).toBeNull();
  expect(mailConfig({})).toBeNull();
});
it("resolves only notified users with a current authorized address",()=>{
  const addresses=mailRecipients(["admin","owner","revoked","none"],{username:"admin",email:"admin@example.org"},[
    {username:"owner",email:"ops@example.org"},{username:"none",email:null},{username:"dev",email:"dev@example.org"},
  ]);
  expect([...addresses]).toEqual([["admin","admin@example.org"],["owner","ops@example.org"]]);
});
