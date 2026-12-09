(function(){
  var targets=[].slice.call(document.querySelectorAll('.cursor-grid-dark, .cursor-grid-light'));
  if(!targets.length) return;
  if(!window.matchMedia||!window.matchMedia('(hover: hover) and (pointer: fine)').matches) return;
  var SPOT_MARGIN=280, rafId=null, lastX=null, lastY=null;
  function applySpot(){
    rafId=null;
    if(lastX===null||lastY===null) return;
    var coords=targets.map(function(el){
      var r=el.getBoundingClientRect();
      var inRange=lastX>=r.left-SPOT_MARGIN&&lastX<=r.right+SPOT_MARGIN&&lastY>=r.top-SPOT_MARGIN&&lastY<=r.bottom+SPOT_MARGIN;
      return inRange?{el:el,x:(lastX-r.left)+'px',y:(lastY-r.top)+'px'}:{el:el,x:'-9999px',y:'-9999px'};
    });
    for(var i=0;i<coords.length;i++){
      coords[i].el.style.setProperty('--spot-x',coords[i].x);
      coords[i].el.style.setProperty('--spot-y',coords[i].y);
    }
  }
  function scheduleSpot(){ if(rafId===null) rafId=requestAnimationFrame(applySpot); }
  document.addEventListener('mousemove',function(e){ lastX=e.clientX; lastY=e.clientY; scheduleSpot(); },{passive:true});
  window.addEventListener('scroll',function(){ if(lastX!==null&&lastY!==null) scheduleSpot(); },{passive:true});
  document.addEventListener('mouseleave',function(){
    lastX=null; lastY=null;
    for(var i=0;i<targets.length;i++){
      targets[i].style.setProperty('--spot-x','-9999px');
      targets[i].style.setProperty('--spot-y','-9999px');
    }
  });
})();
