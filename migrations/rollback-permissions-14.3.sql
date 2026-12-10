CREATE OR REPLACE FUNCTION bm_private.pos_access(p_token text, p_action text, p_expected bigint, p_request uuid, p_data jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; aid uuid; h bytea;
begin
 if p_token is null or p_token !~ '^[0-9a-f]{64}$' then return jsonb_build_object('status','denied');end if;
 h:=extensions.digest(p_token,'sha256');
 select account_id into aid from bm_private.pos_sessions where token_hash=h and not revoked and expires_at>now();
 if not found then return jsonb_build_object('status','denied');end if;
 select * into a from bm_private.pos_accounts where id=aid for update;
 if not found or not a.active or a.locked or (a.expires_at is not null and a.expires_at<=now()) or not(a.permissions @> array['sales','cash','history','prices','inventory','stats']::text[]) or not exists(select 1 from bm_private.pos_sessions where token_hash=h and not revoked and expires_at>now()) then return jsonb_build_object('status','denied');end if;
 if p_action='logout' then update bm_private.pos_sessions set revoked=true where token_hash=h;return jsonb_build_object('status','ok');end if;
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_action='read' then null;
 elsif p_action='claim' then
 if s.revision is distinct from p_expected or (s.writer_id is not null and s.writer_id<>a.id) then return jsonb_build_object('status','conflict');end if;
 update bm_private.pos_state set writer_id=a.id where workspace_id=a.workspace_id returning * into s;
 elsif p_action='release' or p_action='recover' then
 if s.revision is distinct from p_expected or (p_action='release' and s.writer_id is distinct from a.id) or (p_action='recover' and a.role<>'admin') then return jsonb_build_object('status','conflict');end if;
 update bm_private.pos_state set writer_id=null where workspace_id=a.workspace_id returning * into s;
 elsif p_action='save' then
 if s.writer_id is distinct from a.id then return jsonb_build_object('status','conflict');end if;
 if p_request is null or p_expected is null or p_expected<0 then return jsonb_build_object('status','invalid');end if;
 if s.revision=p_expected+1 and s.last_request=p_request then return jsonb_build_object('status','saved','revision',s.revision);end if;
 if s.revision<>p_expected then return jsonb_build_object('status','conflict');end if;
 if (jsonb_typeof(p_data)='object' and jsonb_typeof(p_data->'sales')='array' and jsonb_typeof(p_data->'cashDays')='object' and jsonb_typeof(p_data->'prices')='object' and jsonb_typeof(p_data->'inventory')='object' and octet_length(p_data::text)<=4000000) is not true then return jsonb_build_object('status','invalid');end if;
 update bm_private.pos_state set revision=revision+1,data=p_data,last_request=p_request,updated_at=clock_timestamp() where workspace_id=a.workspace_id returning * into s;
 insert into bm_private.pos_revisions(workspace_id,revision,request_id,account_id,data) values(a.workspace_id,s.revision,p_request,a.id,p_data);
 return jsonb_build_object('status','saved','revision',s.revision);
 else return jsonb_build_object('status','invalid');end if;
 return jsonb_build_object('status','ok','alias',a.alias,'role',a.role,'writer',coalesce(s.writer_id=a.id,false),'writer_alias',(select alias from bm_private.pos_accounts where id=s.writer_id),'revision',s.revision,'data',s.data,'last_request',s.last_request,'updated_at',s.updated_at);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_multi_guard(p_token text, p_action text, p_expected bigint, p_request uuid, p_data jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb; a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; prior bigint; clean jsonb;
begin
 if p_action in ('read','logout') then return bm_private.pos_multi(p_token,p_action,p_expected,p_request,p_data);end if;
 if p_action not in ('save','reset') or p_action is null then return jsonb_build_object('status','invalid');end if;
 access:=bm_private.pos_access(p_token,'read',null,null,null);
 if access->>'status' is distinct from 'ok' then return access;end if;
 select ac.* into strict a from bm_private.pos_sessions ss join bm_private.pos_accounts ac on ac.id=ss.account_id where ss.token_hash=extensions.digest(p_token,'sha256');
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_action='reset' then
  if a.role<>'admin' then return jsonb_build_object('status','denied');end if;
  select revision into prior from bm_private.pos_revisions where workspace_id=a.workspace_id and request_id=p_request and account_id=a.id;
  if found then return jsonb_build_object('status','saved','revision',prior);end if;
  if p_expected is distinct from s.revision or s.data is null or jsonb_array_length(coalesce(s.data->'pendingOrders','[]'::jsonb))>0 then return jsonb_build_object('status','conflict');end if;
  clean:=s.data||'{"sales":[],"cashDays":{},"stockLog":[],"cancelledSales":[],"pendingOrders":[]}'::jsonb;
  return bm_private.pos_multi(p_token,'save',p_expected,p_request,clean);
 end if;
 -- Prevent ordinary cashier saves from silently removing sales or cash days.
 -- A normal cancellation must retain the sale in the cancellation history.
 if a.role<>'admin' and s.data is not null and p_expected=s.revision and (
 exists(select 1 from jsonb_array_elements(s.data->'sales') x where not exists(select 1 from jsonb_array_elements(coalesce(p_data->'sales','[]'::jsonb)) y where y->>'id'=x->>'id') and not exists(select 1 from jsonb_array_elements(coalesce(p_data->'cancelledSales','[]'::jsonb)) y where y->>'id'=x->>'id'))
 or exists(select 1 from jsonb_object_keys(s.data->'cashDays') k where not(coalesce(p_data->'cashDays','{}'::jsonb) ? k))
 or exists(select 1 from jsonb_array_elements(coalesce(s.data->'cancelledSales','[]'::jsonb)) x where not exists(select 1 from jsonb_array_elements(coalesce(p_data->'cancelledSales','[]'::jsonb)) y where y->>'id'=x->>'id'))
 ) then return jsonb_build_object('status','denied');end if;
 return bm_private.pos_multi(p_token,p_action,p_expected,p_request,p_data);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_queued_sale(p_token text, p_expected bigint, p_request uuid, p_sale jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb; a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; b jsonb; d text; old_day jsonb; new_day jsonb; inv jsonb; logs jsonb; deductions jsonb; k text; v jsonb; n int; prior bigint; snap jsonb;
begin
 access:=bm_private.pos_access(p_token,'read',null,null,null);
 if access->>'status' is distinct from 'ok' then return access;end if;
 select ac.* into strict a from bm_private.pos_sessions ss join bm_private.pos_accounts ac on ac.id=ss.account_id where ss.token_hash=extensions.digest(p_token,'sha256');
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_request is null or p_expected is null or p_expected<1 or p_expected>s.revision then return jsonb_build_object('status','invalid');end if;
 select revision into prior from bm_private.pos_revisions where workspace_id=a.workspace_id and request_id=p_request and account_id=a.id;
 if found then return jsonb_build_object('status','saved','revision',prior);end if;
 if (jsonb_typeof(p_sale)='object' and jsonb_typeof(p_sale->'items')='array' and jsonb_array_length(p_sale->'items') between 1 and 500 and octet_length(p_sale::text)<120000 and p_sale->>'id' ~ '^[a-zA-Z0-9_-]{1,120}$' and jsonb_typeof(p_sale->'total')='number' and (p_sale->>'total')::numeric>=0 and not(p_sale ? 'correctsSaleId') and not(p_sale ? 'pendingOrderIds')) is not true then return jsonb_build_object('status','invalid');end if;
 d:=p_sale->>'date';
 if d is distinct from (now() at time zone 'America/Mexico_City')::date::text then return jsonb_build_object('status','cash_closed');end if;
 if p_expected=s.revision then b:=s.data;else select data into b from bm_private.pos_revisions where workspace_id=a.workspace_id and revision=p_expected;end if;
 if b is null then return jsonb_build_object('status','conflict');end if;
 old_day:=b->'cashDays'->d;new_day:=s.data->'cashDays'->d;
 if old_day->>'openedAt' is null or old_day->>'openedAt' is distinct from new_day->>'openedAt' or new_day->>'opened' is distinct from 'true' or new_day->>'closed'='true' or old_day->>'closed'='true' then return jsonb_build_object('status','cash_closed');end if;
 if exists(select 1 from jsonb_array_elements(p_sale->'items') x where x->>'category'='drink' and ((b->'inventory') ? (x->>'productId')) is distinct from ((s.data->'inventory') ? (x->>'productId'))) then return jsonb_build_object('status','stock_conflict');end if;
 select coalesce(jsonb_object_agg(product,qty),'{}'::jsonb) into deductions from (select x->>'productId' product,count(*) qty from jsonb_array_elements(p_sale->'items') x where x->>'category'='drink' and (b->'inventory') ? (x->>'productId') group by 1) q;
 if deductions is distinct from p_sale->'stockDeductions' then return jsonb_build_object('status','stock_conflict');end if;
 inv:=b->'inventory';logs:=coalesce(b->'stockLog','[]'::jsonb);
 for k,v in select key,value from jsonb_each(deductions) loop
 n:=(v::text)::int;
 if (inv->k->>'fridge')::int<n then return jsonb_build_object('status','stock_conflict');end if;
 inv:=jsonb_set(inv,array[k,'fridge'],to_jsonb((inv->k->>'fridge')::int-n));
 logs:=logs||jsonb_build_array(jsonb_build_object('id',k,'label','Venta','warehouse',0,'fridge',-n,'date',d,'timestamp',p_sale->>'timestamp'));
 end loop;
 snap:=b||jsonb_build_object('sales',(b->'sales')||jsonb_build_array(p_sale),'inventory',inv,'stockLog',logs);
 return bm_private.pos_multi_guard(p_token,'save',p_expected,p_request,snap);
end $function$;
revoke execute on function public.bm_pos_scoped_login(uuid,text,text),public.bm_pos_scoped(text,text,bigint,uuid,jsonb),bm_private.pos_scoped_login(uuid,text,text),bm_private.pos_scoped(text,text,bigint,uuid,jsonb) from anon,authenticated;
